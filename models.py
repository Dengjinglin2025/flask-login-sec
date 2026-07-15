"""
models.py — 用户数据模型与数据库操作辅助模块
封装 users 表的全部 CRUD 操作，包括：
- 数据库初始化与结构迁移
- 用户账号锁定（原子递增、持久化）
- 用户余额持久化
- IP风控持久化
- 上传次数持久化
"""
import sqlite3
import os
import datetime
import json


def get_db_path():
    return os.path.join("data", "users.db")


def get_connection():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(get_db_path(), timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def migrate_all():
    """全量数据库迁移：补齐所有业务字段"""
    conn = get_connection()
    cursor = conn.cursor()

    # ===== users 表字段 =====
    # fail_count（登录失败计数）
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN fail_count INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    # lock_end_time（账号锁定到期时间）
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN lock_end_time TIMESTAMP")
    except sqlite3.OperationalError:
        pass
    # balance（用户余额持久化）
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN balance REAL NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    # upload_count（当日上传次数）
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN upload_count INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    # upload_date（上传日期，用于每日重置）
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN upload_date TEXT")
    except sqlite3.OperationalError:
        pass

    # ===== ip_blacklist 表 =====
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_blacklist (
            ip TEXT PRIMARY KEY,
            error_num INTEGER NOT NULL DEFAULT 0,
            lock_end_time REAL NOT NULL DEFAULT 0,
            last_submit_time REAL NOT NULL DEFAULT 0
        )
    """)

    # ===== init_config 表（存放secret_key等全局配置）=====
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS config (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# ==================== 用户加载与持久化 ====================

def load_all_users():
    """从DB加载用户数据到内存USERS字典"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    rows = cursor.fetchall()
    conn.close()

    users = {}
    for row in rows:
        u = dict(row)
        username = u["username"]
        users[username] = {
            "id": u["id"],
            "username": username,
            "password": u["password"],
            "role": "admin" if username == "admin" else "user",
            "email": u["email"] or "",
            "phone": u["phone"] or "",
            "balance": u["balance"] or 0,
        }
    return users


def save_user_balance(username, balance):
    """持久化用户余额到DB"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (balance, username))
    conn.commit()
    conn.close()


# ==================== 登录失败计数与锁定（原子操作）====================

def increment_fail_count(username):
    """
    原子递增 fail_count，解决并发竞态
    - 使用 SQL 自增操作：UPDATE fail_count = fail_count + 1
    - 返回 (new_count, lock_time_str)
    """
    conn = get_connection()
    cursor = conn.cursor()

    # 原子自增
    cursor.execute(
        "UPDATE users SET fail_count = fail_count + 1 WHERE username = ?",
        (username,)
    )
    # 查询新值
    cursor.execute("SELECT fail_count FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return (0, None)

    new_count = row["fail_count"]
    lock_time_str = None

    if new_count >= 5:
        lock_time = datetime.datetime.now() + datetime.timedelta(minutes=1)
        lock_time_str = lock_time.strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "UPDATE users SET lock_end_time = ? WHERE username = ?",
            (lock_time_str, username)
        )

    conn.commit()
    conn.close()
    return (new_count, lock_time_str)


def reset_fail_count(username):
    """登录成功：重置 fail_count = 0，lock_end_time = NULL"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET fail_count = 0, lock_end_time = NULL WHERE username = ?",
        (username,)
    )
    conn.commit()
    conn.close()


def is_account_locked(username):
    """检查用户账号是否被DB锁定"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT lock_end_time FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row or not row["lock_end_time"]:
        return (False, "")

    try:
        lock_end = datetime.datetime.strptime(row["lock_end_time"], "%Y-%m-%d %H:%M:%S")
        if datetime.datetime.now() < lock_end:
            return (True, "登录受限：该账号密码错误次数过多，已临时锁定1分钟，请等待锁定结束后重试")
    except ValueError:
        pass

    return (False, "")


# ==================== IP风控持久化 ====================

def load_ip_blacklist():
    """从DB加载IP黑名单到内存"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM ip_blacklist")
    rows = cursor.fetchall()
    conn.close()

    blacklist = {}
    for row in rows:
        r = dict(row)
        blacklist[r["ip"]] = {
            "error_num": r["error_num"],
            "lock_end_time": r["lock_end_time"],
            "last_submit_time": r["last_submit_time"],
        }
    return blacklist


def save_ip_entry(ip, data):
    """持久化单个IP风控记录"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR REPLACE INTO ip_blacklist (ip, error_num, lock_end_time, last_submit_time)
        VALUES (?, ?, ?, ?)
    """, (ip, data["error_num"], data["lock_end_time"], data["last_submit_time"]))
    conn.commit()
    conn.close()


def delete_ip_entry(ip):
    """删除IP风控记录（登录成功时）"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM ip_blacklist WHERE ip = ?", (ip,))
    conn.commit()
    conn.close()


# ==================== 上传次数持久化 ====================

def get_upload_info(username):
    """获取用户上传计数和日期"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT upload_count, upload_date FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {"count": row["upload_count"], "date": row["upload_date"]}
    return {"count": 0, "date": None}


def update_upload_count(username, count, date_str):
    """更新用户上传计数"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET upload_count = ?, upload_date = ? WHERE username = ?",
        (count, date_str, username)
    )
    conn.commit()
    conn.close()


# ==================== 用户注册 ====================

def create_user(username, password, email, phone):
    """创建新用户（存入DB），返回新用户ID"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (username, password, email, phone, balance) VALUES (?, ?, ?, ?, 0)",
        (username, password, email, phone)
    )
    user_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return user_id
