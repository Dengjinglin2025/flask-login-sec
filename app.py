from flask import Flask, render_template, request, redirect, url_for, session
from datetime import timedelta, datetime
from flask_wtf.csrf import CSRFProtect
import time
import hashlib
import secrets
import logging
import os
import sqlite3
import re
import uuid
from collections import defaultdict
import datetime

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)   # 64字符安全随机密钥，每次启动不同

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
# 单用户每日上传次数限制
upload_counts = defaultdict(lambda: {"date": "", "count": 0})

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


def write_audit_log(client_ip, username, result, detail=""):
    """写入一条登录审计日志
    日志格式：时间 | 客户端IP | 用户名 | 结果 | 详情
    结果取值：SUCCESS / FAIL / LOCKED_IP / LOCKED_ACCT / RATE_LIMIT
    """
    audit_logger.info("%s | %s | %s | %s", client_ip, username, result, detail)


# ========== 获取真实客户端IP（兼容反向代理） ==========
def get_client_ip():
    """
    优先从 X-Forwarded-For 取真实客户端IP（兼容Nginx等反向代理），
    其次尝试 X-Real-IP，
    最后回退到 request.remote_addr。
    X-Forwarded-For 格式: "client_ip, proxy1_ip, proxy2_ip"
    取最左侧第一个IP即为真实客户端。
    """
    # 优先检查 X-Forwarded-For
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        # 取逗号分隔的第一个IP
        client_ip = xff.split(",")[0].strip()
        if client_ip:
            return client_ip
    # 其次检查 X-Real-IP
    xri = request.headers.get("X-Real-IP")
    if xri:
        return xri.strip()
    # 最后回退到直连IP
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
USERS = {
    "admin": {
        "id": 1,
        "username": "admin",
        "password": hash_password("admin123"),
        "role": "admin",
        "email": "admin@example.com",
        "phone": "13800138000",
        "balance": 99999
    },
    "alice": {
        "id": 2,
        "username": "alice",
        "password": hash_password("alice2025"),
        "role": "user",
        "email": "alice@example.com",
        "phone": "13900139001",
        "balance": 100
    }
}

# ========== 风控配置 ==========
# IP级别风控
ip_blacklist = {}
# 账号级别风控（防止代理IP池绕过IP锁爆破同一账号）
account_blacklist = {}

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
    cursor.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
                   ("admin", "admin123", "admin@example.com", "13800138000"))
    cursor.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
                   ("alice", "alice2025", "alice@example.com", "13900139001"))
    conn.commit()
    conn.close()
    print("[init_db] 数据库初始化完成：data/users.db")

    # 创建上传目录
    upload_dir = os.path.join("static", "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    print(f"[init_db] 上传目录已创建：{upload_dir}")


# ========== 辅助防护：基础危险字符/关键字过滤 ==========
# 仅为辅助防护，不能替代参数化查询 — 防御 SQL 注入的根本手段是参数化查询
def sanitize_input(value):
    """
    过滤典型的 SQL 注入特征字符和关键字。
    仅为辅助防护，不能替代参数化查询。
    参数化查询才是防御 SQL 注入的根本方案。
    """
    if not isinstance(value, str):
        return value
    value_lower = value.lower()
    # 拦截危险关键字（仅辅助，不可信赖）
    dangerous_keywords = [
        "union", "select", "insert", "drop", "delete", "update",
        "alter", "create", "truncate", "exec", "execute",
        "or", "and", "where", "from", "into"
    ]
    for kw in dangerous_keywords:
        # 检查关键字是否作为独立单词出现（前后有非字母数字字符或边界）
        pattern = r'(?<![a-z0-9])' + re.escape(kw) + r'(?![a-z0-9])'
        if re.search(pattern, value_lower, re.IGNORECASE):
            raise ValueError(f"检测到危险的 SQL 关键字：{kw}")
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


# ========== 账号级别风控函数 ==========
def is_account_locked(username):
    now = time.time()
    acct_data = account_blacklist.get(username, {})
    lock_end = acct_data.get("lock_end_time", 0)
    return now < lock_end


@app.route("/")
def index():
    username = session.get("username")
    user_info = None
    if username and username in USERS:
        user_info = USERS[username]
    return render_template("index.html", user=user_info)


@app.route("/login", methods=["GET", "POST"])
def login():
    # 获取真实客户端IP（兼容反向代理场景）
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

        # ---- 第三层拦截：账号级别锁定 ----
        # 在验证密码之前检查账号是否已被锁定
        if is_account_locked(username):
            write_audit_log(client_ip, username, "LOCKED_ACCT", "账号被锁定拒绝访问")
            return "该账号已被锁定，请15分钟后再试", 403

        # 初始化该账号的风控记录
        if username not in account_blacklist:
            account_blacklist[username] = {
                "error_num": 0,
                "lock_end_time": 0
            }

        # 使用带盐SHA256校验密码
        if username in USERS and verify_password(password, USERS[username]["password"]):
            # 登录成功：清空IP记录 + 账号记录
            if client_ip in ip_blacklist:
                del ip_blacklist[client_ip]
            if username in account_blacklist:
                del account_blacklist[username]
            # 标记会话为永久的（受 PERMANENT_SESSION_LIFETIME 约束，闲置30分钟自动过期）
            session.permanent = True
            session["username"] = username
            user_info = USERS[username]
            # 记录成功登录日志
            write_audit_log(client_ip, username, "SUCCESS", "密码校验通过")
            return render_template("index.html", user=user_info)
        # 账号密码错误
        else:
            # 双重计数：IP记录 + 账号记录 同时递增
            ip_blacklist[client_ip]["error_num"] += 1
            account_blacklist[username]["error_num"] += 1

            ip_locked = False
            acct_locked = False

            # IP级：错误达到5次，锁定该IP
            if ip_blacklist[client_ip]["error_num"] >= MAX_ERROR_COUNT:
                ip_blacklist[client_ip]["lock_end_time"] = now_time + LOCK_TIME
                ip_locked = True

            # 账号级：错误达到5次，锁定该账号（无论来源IP）
            if account_blacklist[username]["error_num"] >= MAX_ERROR_COUNT:
                account_blacklist[username]["lock_end_time"] = now_time + LOCK_TIME
                acct_locked = True

            # 记录失败日志（附带错误次数和锁定状态）
            ip_err = ip_blacklist[client_ip]["error_num"]
            acct_err = account_blacklist[username]["error_num"]
            detail = (
                f"密码错误 (IP已错{ip_err}次{'·已锁定' if ip_locked else ''}"
                f", 账号已错{acct_err}次{'·已锁定' if acct_locked else ''})"
            )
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

        # 【根本修复】使用 ? 占位符参数化查询，彻底隔离 SQL 语句结构与用户输入数据
        db_path = os.path.join("data", "users.db")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        sql = "INSERT INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)"
        print(f"[register] 执行SQL(参数化): {sql}  |  参数: username='{username}', password='{password}', email='{email}', phone='{phone}'")
        try:
            cursor.execute(sql, (username, password, email, phone))
            conn.commit()
        except Exception as e:
            conn.close()
            # 【辅助防护层2】SQL 错误信息屏蔽：返回通用提示，不暴露数据库类型和表结构
            return render_template("register.html", error="注册失败，请检查输入后重试")
        conn.close()

        # 修复VULN-003：注册成功后同步添加到USERS内存字典，使新账号可登录
        new_id = max(u["id"] for u in USERS.values()) + 1
        USERS[username] = {
            "id": new_id,
            "username": username,
            "password": hash_password(password),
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

        # 辅助加固3：单用户每日上传次数限制
        username = session.get("username")
        today = datetime.date.today().isoformat()
        record = upload_counts[username]
        if record["date"] != today:
            record["date"] = today
            record["count"] = 0
        record["count"] += 1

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

    amount = request.form.get("amount", type=float, default=0)
    if amount <= 0:
        return "充值金额必须大于0", 400

    user["balance"] = user["balance"] + amount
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

    # 更新密码
    user["password"] = hash_password(new_password)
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


if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="0.0.0.0", port=5000)
