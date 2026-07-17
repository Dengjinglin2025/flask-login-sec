from flask import Flask, render_template, request, redirect, url_for, session
from datetime import timedelta
from flask_wtf.csrf import CSRFProtect
import time
import hashlib
import secrets
import logging
import os
import sqlite3
import re
import json
import uuid
import datetime as dt
import models
import urllib.request
import urllib.error
import urllib.parse
import socket
import ipaddress
import subprocess
import platform
import shlex
import xml.etree.ElementTree as ET

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "flask-login-sec-2026-fallback-key")  # 优先读取环境变量，兼容兜底

# 关闭框架版本信息泄露
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0  # 开发用，生产按需调整

# ========== 上传文件配置 ==========
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 最大上传16MB

# ========== 文件上传安全校验配置 ==========
ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp'}
# 图片文件头部魔术数字
IMAGE_MAGIC_SIGNATURES = [
    (b'\xff\xd8\xff', 'jpeg'),
    (b'\x89PNG\r\n\x1a\n', 'png'),
    (b'GIF87a', 'gif'),
    (b'GIF89a', 'gif'),
    (b'BM', 'bmp'),
]
MAX_DAILY_UPLOAD = 10  # 单用户每日上传上限

# ========== CSRF 保护 ==========
csrf = CSRFProtect(app)

# ========== 会话配置 ==========
# 设置会话永久有效期为30分钟，闲置超时自动失效
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_PERMANENT"] = True

# ========== 登录审计日志 ==========
LOG_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(LOG_DIR, "login_audit.log")

audit_logger = logging.getLogger("login_audit")
audit_logger.setLevel(logging.INFO)
# 防止重复添加handler
if not audit_logger.handlers:
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    )
    audit_logger.addHandler(file_handler)


# 隐藏框架版本信息泄露
@app.after_request
def hide_server_header(response):
    response.headers.pop("Server", None)
    return response


def write_audit_log(client_ip, username, result, detail=""):
    """写入一条登录审计日志
    日志格式：时间 | 客户端IP | 用户名 | 结果 | 详情
    结果取值：SUCCESS / FAIL / LOCKED_IP / LOCKED_ACCT / RATE_LIMIT
    """
    audit_logger.info("%s | %s | %s | %s", client_ip, username, result, detail)


# ========== 获取真实客户端IP（直连部署，不信任代理头） ==========
# 修复VULN-IPSP-01：当前直连部署无反向代理，仅使用remote_addr防止IP伪造
def get_client_ip():
    """仅使用TCP连接层IP，拒绝X-Forwarded-For/IP伪造"""
    return request.remote_addr or "0.0.0.0"


# ========== 带随机盐的SHA256密码加密 ==========
def hash_password(password):
    """生成随机16字节盐值，返回 salt$sha256hex 格式的密码哈希"""
    salt = secrets.token_hex(16)          # 32字符随机盐
    hashed = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}${hashed}"

def verify_password(password, stored):
    """从存储的 salt$sha256hex 中提取盐值，验证密码"""
    if "$" not in stored:
        return False
    salt, stored_hash = stored.split("$", 1)
    return hashlib.sha256((salt + password).encode()).hexdigest() == stored_hash

# 密码以 随机盐$SHA256 格式存储，抵御彩虹表攻击
# 修复VULN-MEM-01：USERS从DB加载，启动后不再硬编码
USERS = {}

# ========== 风控配置 ==========
# IP级别风控（已持久化到DB）
ip_blacklist = {}

MAX_ERROR_COUNT = 5    # 最多输错5次
LOCK_TIME = 15 * 60    # 锁定15分钟，单位秒
MIN_REQUEST_GAP = 1    # 两次登录请求最少间隔1秒，防止狂发包


# ========== SQLite 数据库初始化 ==========
def init_db():
    """初始化SQLite数据库，创建users表并插入默认用户"""
    os.makedirs("data", exist_ok=True)
    db_path = os.path.join("data", "users.db")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            phone TEXT
        )
    """)
    # 插入默认用户，使用 INSERT OR IGNORE 防止重复插入
    # 修复VULN-REG-01：密码统一存储哈希值，不存明文
    cursor.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
                   ("admin", hash_password("admin123"), "admin@example.com", "13800138000"))
    cursor.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
                   ("alice", hash_password("alice2025"), "alice@example.com", "13900139001"))
    conn.commit()
    conn.close()
    print("[init_db] 数据库初始化完成：data/users.db")

    # 创建上传目录
    upload_dir = os.path.join("static", "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    print(f"[init_db] 上传目录已创建：{upload_dir}")

    # 全量数据库迁移（VULN-MEM-01持久化）
    models.migrate_all()

    # 从DB加载用户数据到USERS字典
    global USERS
    USERS = models.load_all_users()
    print(f"[init_db] 从DB加载了 {len(USERS)} 个用户")

    # 从DB加载IP黑名单
    global ip_blacklist
    ip_blacklist = models.load_ip_blacklist()
    print(f"[init_db] 从DB加载了 {len(ip_blacklist)} 条IP风控记录")


# ========== 辅助防护：基础危险字符过滤 ==========
# 仅为辅助防护，不能替代参数化查询 — 防御 SQL 注入的根本手段是参数化查询
def sanitize_input(value):
    """
    过滤典型的 SQL 注入特殊字符，不拦截正常英文单词。
    仅为辅助防护，不能替代参数化查询。
    参数化查询才是防御 SQL 注入的根本方案。
    """
    if not isinstance(value, str):
        return value
    # 拦截单引号、双引号、反引号、分号、注释符等注入危险字符
    dangerous_chars = ["'", '"', "`", ";", "--", "/*", "*/"]
    for ch in dangerous_chars:
        if ch in value:
            raise ValueError(f"输入包含非法字符：{ch}")
    return value


# ========== IP级别风控函数 ==========
def is_ip_locked(client_ip):
    now = time.time()
    ip_data = ip_blacklist.get(client_ip, {})
    lock_end = ip_data.get("lock_end_time", 0)
    return now < lock_end

def is_request_too_fast(client_ip):
    now = time.time()
    ip_data = ip_blacklist.get(client_ip, {})
    last_time = ip_data.get("last_submit_time", 0)
    return now - last_time < MIN_REQUEST_GAP


@app.route("/")
def index():
    username = session.get("username")
    user_info = None
    if username and username in USERS:
        user_info = USERS[username]
    return render_template("index.html", user=user_info)


@app.route("/login", methods=["GET", "POST"])
def login():
    # 获取真实客户端IP（修复VULN-IPSP-01：直连仅用remote_addr）
    client_ip = get_client_ip()
    now_time = time.time()

    # 第一层拦截：IP被锁定直接拒绝
    if is_ip_locked(client_ip):
        write_audit_log(client_ip, "-", "LOCKED_IP", "IP被锁定拒绝访问")
        return "登录尝试次数超限，该IP已锁定15分钟", 403

    # 第二层拦截：短时间重复提交，禁止发包
    if is_request_too_fast(client_ip):
        write_audit_log(client_ip, "-", "RATE_LIMIT", "请求频率超限被拦截")
        return "操作过于频繁，请等待1秒后重试", 403

    # 初始化该IP的记录信息
    if client_ip not in ip_blacklist:
        ip_blacklist[client_ip] = {
            "error_num": 0,
            "lock_end_time": 0,
            "last_submit_time": now_time
        }
    # 更新本次提交时间
    ip_blacklist[client_ip]["last_submit_time"] = now_time

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # ---- 第三层拦截：账号级别锁定（统一由DB管控） ----
        # 修复VULN-LOCK-01：废弃内存级账号锁定，统一使用DB lock_end_time管控
        db_locked, db_lock_msg = models.is_account_locked(username)
        if db_locked:
            write_audit_log(client_ip, username, "LOCKED_ACCT", "DB账号锁定拒绝访问")
            return render_template("login.html", error=db_lock_msg), 403

        # 使用带盐SHA256校验密码
        if username in USERS and verify_password(password, USERS[username]["password"]):
            # 登录成功：清空IP记录
            if client_ip in ip_blacklist:
                del ip_blacklist[client_ip]
                models.delete_ip_entry(client_ip)
            # DB持久化：重置账号错误计数与锁定状态
            models.reset_fail_count(username)
            # 标记会话为永久的
            session.permanent = True
            session["username"] = username
            session["ip"] = client_ip
            session["ua"] = request.headers.get("User-Agent", "")
            user_info = USERS[username]
            write_audit_log(client_ip, username, "SUCCESS", "密码校验通过")
            return render_template("index.html", user=user_info)
        # 账号密码错误
        else:
            # IP计数递增
            ip_blacklist[client_ip]["error_num"] += 1

            # DB原子递增（修复VULN-RACE-01：原子SQL操作防并发竞态）
            db_fail_count, db_lock_time = models.increment_fail_count(username)

            ip_locked = False

            # IP级：错误达到5次，锁定该IP（持久化到DB）
            if ip_blacklist[client_ip]["error_num"] >= MAX_ERROR_COUNT:
                ip_blacklist[client_ip]["lock_end_time"] = now_time + LOCK_TIME
                ip_locked = True

            # 持久化IP记录到DB
            models.save_ip_entry(client_ip, ip_blacklist[client_ip])

            # 记录失败日志
            ip_err = ip_blacklist[client_ip]["error_num"]
            detail = f"密码错误 (IP已错{ip_err}次{'·已锁定' if ip_locked else ''})"
            write_audit_log(client_ip, username, "FAIL", detail)

            return render_template("login.html", error="用户名或密码错误，请重试")

    return render_template("login.html")


@app.route("/logout")
def logout():
    # 清空全部会话数据，彻底登出
    session.clear()
    return redirect("/")


@app.route("/register", methods=["GET", "POST"])
def register():
    """用户注册路由（已修复：使用参数化查询替代f-string拼接）"""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()

        # 【辅助防护层1】危险字符/关键字过滤（仅为辅助防护，不能替代参数化查询）
        try:
            for field in [username, password, email, phone]:
                sanitize_input(field)
        except ValueError as e:
            return render_template("register.html", error=f"输入包含非法字符：{e}")

        # 修复VULN-REG-01：注册数据统一使用哈希密码存储，通过models写入DB+内存
        hashed_pw = hash_password(password)
        try:
            new_id = models.create_user(username, hashed_pw, email, phone)
        except Exception as e:
            return render_template("register.html", error="注册失败，请检查输入后重试")
        USERS[username] = {
            "id": new_id,
            "username": username,
            "password": hashed_pw,
            "email": email,
            "phone": phone,
            "balance": 0
        }
        return redirect(url_for("login", registered="success"))

    return render_template("register.html")


@app.route("/search")
def search():
    """用户搜索路由（已修复：使用参数化查询替代f-string拼接）"""
    keyword = request.args.get("keyword", "").strip()

    if not keyword:
        return redirect(url_for("index"))

    # 【辅助防护层1】危险字符/关键字过滤（仅为辅助防护，不能替代参数化查询）
    try:
        sanitize_input(keyword)
    except ValueError as e:
        username = session.get("username")
        user_info = None
        if username and username in USERS:
            user_info = USERS[username]
        return render_template("index.html", user=user_info, search_results=[], keyword=keyword)

    # 【根本修复】使用 ? 占位符参数化查询，彻底隔离 SQL 语句结构与用户输入数据
    db_path = os.path.join("data", "users.db")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    sql = "SELECT id, username, email, phone FROM users WHERE username LIKE ? OR email LIKE ?"
    like_param = f"%{keyword}%"
    print(f"[search] 执行SQL(参数化): {sql}  |  参数: like='{like_param}'")
    try:
        cursor.execute(sql, (like_param, like_param))
        rows = cursor.fetchall()
    except Exception as e:
        conn.close()
        # 【辅助防护层2】SQL 错误信息屏蔽：返回通用提示，不暴露数据库类型和表结构
        rows = []
    conn.close()

    # 将查询结果以列表形式传入模板
    username = session.get("username")
    user_info = None
    if username and username in USERS:
        user_info = USERS[username]

    return render_template("index.html", user=user_info, search_results=rows, keyword=keyword)


@app.route("/upload", methods=["GET", "POST"])
def upload():
    """用户头像上传路由（需要登录，已修复：白名单+UUID重命名+文件头校验）"""
    # 未登录时跳转到登录页
    if not session.get("username"):
        return redirect(url_for("login"))

    if request.method == "POST":
        # 检查是否有文件上传
        file = request.files.get("file")
        if not file or file.filename == "":
            return render_template("upload.html", error="请选择要上传的文件")

        # 核心修复1：白名单后缀校验
        original_filename = file.filename
        if '.' not in original_filename:
            return render_template("upload.html", error="仅允许上传图片文件（jpg/jpeg/png/gif/bmp/webp）"), 400
        ext = original_filename.rsplit('.', 1)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return render_template("upload.html", error="仅允许上传图片文件（jpg/jpeg/png/gif/bmp/webp）"), 400

        # 核心修复3：文件头魔术数字校验
        file.seek(0)
        file_bytes = file.read(16)
        file.seek(0)
        is_valid_image = any(file_bytes.startswith(magic) for magic, _ in IMAGE_MAGIC_SIGNATURES)
        if not is_valid_image:
            return render_template("upload.html", error="文件内容不是合法图片格式"), 400

        # 核心修复2：UUID重命名存储，丢弃用户原始文件名
        safe_filename = f"{uuid.uuid4().hex}.{ext}"

        # 辅助加固2：异常捕获屏蔽详细报错
        upload_dir = os.path.join("static", "uploads")
        try:
            os.makedirs(upload_dir, exist_ok=True)
            file.save(os.path.join(upload_dir, safe_filename))
        except PermissionError:
            print(f"[upload] 权限不足")
            return render_template("upload.html", error="文件上传失败，请稍后重试"), 500
        except OSError as e:
            print(f"[upload] 磁盘/IO错误: {e}")
            return render_template("upload.html", error="文件上传失败，请稍后重试"), 500
        except Exception as e:
            print(f"[upload] 未知错误: {e}")
            return render_template("upload.html", error="文件上传失败，请稍后重试"), 500

        # 辅助加固3：单用户每日上传次数限制（修复VULN-MEM-01：持久化到DB）
        username = session.get("username")
        today_str = dt.date.today().isoformat()
        upload_info = models.get_upload_info(username)
        upload_date = upload_info["date"]
        upload_count = upload_info["count"]
        if upload_date != today_str:
            upload_count = 0
            upload_date = today_str
        upload_count += 1
        if upload_count > MAX_DAILY_UPLOAD:
            return render_template("upload.html", error=f"每日上传次数已达上限（{MAX_DAILY_UPLOAD}次）"), 429
        models.update_upload_count(username, upload_count, upload_date)

        # 生成文件访问 URL
        file_url = url_for("static", filename=f"uploads/{safe_filename}")
        return render_template("upload.html", success=True, file_url=file_url, filename=safe_filename)

    return render_template("upload.html")


# ========== 个人中心 ==========
def get_user_by_id(user_id):
    """根据 user_id 从 USERS 中查找用户"""
    for u in USERS.values():
        if u["id"] == user_id:
            return u
    return None


@app.route("/profile")
def profile():
    """个人中心路由（修复VULN-001：从session获取登录用户，禁止查看他人资料）"""
    username = session.get("username")
    if not username:
        return redirect(url_for("login"))

    user = USERS.get(username)
    if not user:
        return redirect(url_for("login"))

    return render_template("profile.html", user=user)


@app.route("/recharge", methods=["POST"])
def recharge():
    """充值路由（修复VULN-002：从session获取用户，amount必须大于0）"""
    username = session.get("username")
    if not username:
        return redirect(url_for("login"))

    user = USERS.get(username)
    if not user:
        return redirect(url_for("login"))

    amount = request.form.get("amount", type=int, default=0)
    if amount <= 0:
        return "充值金额必须大于0", 400

    # 整型金额运算，避免浮点精度误差
    user["balance"] = user["balance"] + amount
    models.save_user_balance(username, user["balance"])
    return redirect(url_for("profile"))


@app.route("/change-password", methods=["POST"])
def change_password():
    """修改密码路由（已修复：绑定session身份+原密码校验+CSRF防护+二次密码一致性校验）"""
    # 绑定登录会话身份 — 修复VULN-MP-01/VULN-MP-06 水平越权
    username = session.get("username")
    if not username:
        return redirect(url_for("login"))

    user = USERS.get(username)
    if not user:
        return redirect(url_for("login"))

    # 接收表单参数
    old_password = request.form.get("old_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    # 校验原密码 — 修复VULN-MP-02 无原密码校验
    if not verify_password(old_password, user["password"]):
        return "原密码错误", 400

    # 基础输入合法性校验（拔高：长度/空值检测）
    if not new_password:
        return "新密码不能为空", 400
    if len(new_password) < 6:
        return "新密码长度不能少于6位", 400
    if len(new_password) > 64:
        return "新密码长度不能超过64位", 400

    # 二次密码一致性校验 — 修复VULN-MP-03 确认密码后端未校验
    if new_password != confirm_password:
        return "两次输入的密码不一致", 400

    # 禁止新旧密码相同（拔高：合理的策略增强）
    if new_password == old_password:
        return "新密码不能与旧密码相同", 400

    # 更新密码（内存+DB持久化）
    new_hashed = hash_password(new_password)
    user["password"] = new_hashed
    conn = models.get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password = ? WHERE username = ?", (new_hashed, username))
    conn.commit()
    conn.close()
    return redirect(url_for("profile"))


@app.route("/page")
def page():
    """动态页面加载路由（三层纵深防御：黑名单+白名单+realpath边界锁定）"""
    name = request.args.get("name", "").strip()
    if not name:
        return "请指定页面名称", 400

    # ========== 第一层防护：黑名单拦截路径穿越特征字符 ==========
    # 拦截../、..\\、./、.\等全部路径穿越序列
    # 快速过滤明显恶意请求，降低后续防护层压力
    blacklist_patterns = ["../", "..\\", "./", ".\\"]
    for pattern in blacklist_patterns:
        if pattern in name:
            return "页面不存在", 404

    # ========== 第二层防护：合法页面名称白名单校验 ==========
    # 仅放行已在pages目录中存在的页面，拦截所有未授权页面访问
    # 白名单机制确保即使黑名单被绕过，非授权页面也无法读取
    ALLOWED_PAGES = {"help"}
    base_name = name.rsplit(".", 1)[0] if "." in name else name
    if base_name not in ALLOWED_PAGES:
        return "页面不存在", 404

    # ========== 第三层防护：realpath路径规范化锁定访问边界 ==========
    # 将相对路径解析为真实绝对路径，强制校验文件必须位于pages目录内
    # 抵御URL双重编码、Unicode编码拆分、%00截断等各种绕过手段
    pages_abs = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")
    page_path = os.path.join("pages", name)
    real_path = os.path.realpath(page_path)
    real_pages_dir = os.path.realpath(pages_abs)

    # 校验：解析后的文件路径必须以 pages/ 目录路径开头
    if not real_path.startswith(real_pages_dir + os.sep):
        return "页面不存在", 404

    # 读取文件（使用规范化后的real_path）
    if os.path.isfile(real_path):
        with open(real_path, "r", encoding="utf-8") as f:
            content = f.read()
        return render_template("index.html", page_content=content)

    # 尝试加上.html后缀二次读取
    if os.path.isfile(real_path + ".html"):
        with open(real_path + ".html", "r", encoding="utf-8") as f:
            content = f.read()
        return render_template("index.html", page_content=content)

    return "页面不存在", 404


# ========== SSRF 三层纵深防御辅助函数 ==========

# 第一层防御：协议白名单
def _ssrf_validate_protocol(url):
    """仅放行 http:// 和 https://，拦截 file/gopher/dict/ftp 等伪协议"""
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("禁止使用高危伪协议，仅允许HTTP/HTTPS协议")


# 第二层防御：DNS解析 + 内网IP黑名单拦截
def _ssrf_resolve_and_check_ip(url):
    """解析域名获取真实IP，拦截私有网段和回环地址"""
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL格式不正确")

    try:
        ip_str = socket.gethostbyname(hostname)
    except socket.gaierror:
        raise ValueError(f"DNS解析失败，无法访问目标地址")

    ip = ipaddress.ip_address(ip_str)

    # 课堂私网定义：127.0.0.0/8、10.0.0.0/8、192.168.0.0/16、172.16.0.0/12
    if ip.is_loopback or ip.is_private:
        raise ValueError("禁止访问内网地址，仅允许访问公网资源")

    return ip_str


# 自定义处理器：禁止自动跟随重定向（防止301/302绕过防护）
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@app.route("/fetch-url", methods=["POST"])
def fetch_url():
    """URL抓取路由（三层SSRF纵深防御：协议白名单+DNS解析内网拦截+禁止重定向）"""
    if not session.get("username"):
        return redirect(url_for("login"))

    url = request.form.get("url", "").strip()
    if not url:
        return render_template("index.html", fetch_error="请输入URL地址")

    try:
        # ===== 第一层防御：协议白名单 =====
        _ssrf_validate_protocol(url)

        # ===== 第二层防御：DNS解析 + 内网IP拦截 =====
        _ssrf_resolve_and_check_ip(url)

        # ===== 发起请求（第三层防御：禁止跟随重定向） =====
        opener = urllib.request.build_opener(_NoRedirectHandler)
        req = urllib.request.Request(url)

        with opener.open(req, timeout=10) as response:
            status_code = response.status
            raw_content = response.read()
            try:
                content_text = raw_content.decode("utf-8")
            except UnicodeDecodeError:
                content_text = f"[二进制内容，共 {len(raw_content)} 字节]"

            display_content = content_text[:5000]
            if len(content_text) > 5000:
                display_content += "\n\n... (内容已截断，仅显示前5000字符)"

            username = session.get("username")
            user_info = None
            if username and username in USERS:
                user_info = USERS[username]

            return render_template("index.html", user=user_info,
                                   fetch_status=status_code,
                                   fetch_content=display_content,
                                   fetch_url=url)

    except ValueError as e:
        return render_template("index.html", fetch_error=str(e))
    except urllib.error.HTTPError as e:
        return render_template("index.html", fetch_error=f"HTTP错误: {e.code} {e.reason}")
    except urllib.error.URLError as e:
        return render_template("index.html", fetch_error=f"URL访问失败: {e.reason}")
    except Exception as e:
        return render_template("index.html", fetch_error=f"抓取出错: {str(e)}")


@app.route("/ping", methods=["GET", "POST"])
def ping():
    """Ping网络诊断路由（需要登录，使用shlex.quote防注入）"""
    if not session.get("username"):
        return redirect(url_for("login"))

    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        if not ip:
            return render_template("ping.html", ping_output="请输入IP地址或域名")

        # 使用shlex.quote对参数做转义处理，避免shell=True下的命令注入
        try:
            safe_ip = shlex.quote(ip)
            cmd = f"ping -c 3 {safe_ip}"
            output = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, timeout=30)
            result = output.decode("utf-8", errors="replace")
        except subprocess.CalledProcessError as e:
            result = e.output.decode("utf-8", errors="replace") if e.output else f"命令执行失败，返回码: {e.returncode}"
        except subprocess.TimeoutExpired:
            result = "Ping超时：30秒内未收到响应"
        except Exception as e:
            result = f"执行出错: {str(e)}"

        return render_template("ping.html", ping_output=result, ping_ip=ip)

    return render_template("ping.html")


@app.route("/xml-import", methods=["GET", "POST"])
def xml_import():
    """XML数据导入路由（已修复：禁用外部实体+删除文件读取+异常屏蔽）"""
    if not session.get("username"):
        return redirect(url_for("login"))

    if request.method == "POST":
        xml_data = request.form.get("xml_data", "").strip()
        if not xml_data:
            return render_template("xml_import.html", error="请输入XML数据")

        # 【辅助防御1】关键字预检：快速拦截含DOCTYPE/ENTITY的恶意XML
        # 使用正则精确匹配<!DOCTYPE和<!ENTITY结构，避免误杀内容中的普通关键字SYSTEM
        xml_upper = xml_data.upper()
        if re.search(r'<!DOCTYPE|<!ENTITY', xml_upper):
            return render_template("xml_import.html", error="不支持包含DTD/外部实体引用的XML"), 400

        try:
            # 【根本修复】使用默认XML解析器（Python 3.x默认已禁用外部实体加载）
            root = ET.fromstring(xml_data)

            # 提取 user 节点的 name 和 email
            users = []
            for user_elem in root.findall(".//user"):
                name_el = user_elem.find("name")
                email_el = user_elem.find("email")
                user_info = {}
                if name_el is not None:
                    user_info["name"] = name_el.text
                if email_el is not None:
                    user_info["email"] = email_el.text
                if user_info:
                    users.append(user_info)

            result = {"status": "success", "users": users}
            return render_template("xml_import.html", result=json.dumps(result, indent=2, ensure_ascii=False))

        # 【辅助防御2】统一异常捕获，屏蔽原生Traceback和路径信息
        except Exception:
            return render_template("xml_import.html", error="XML解析失败，请检查输入格式"), 400

    return render_template("xml_import.html")


if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="0.0.0.0", port=5000, threaded=False)
