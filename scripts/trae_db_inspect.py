"""解密 TRAE AI-Agent 数据库并导出会话结构/账号隔离字段（只读）。

需要先有 enc_key（用 trae_db_key.py 从内存提取）。解密到临时文件后在同进程
内打开，导出：
- 所有表与行数
- 会话核心表字段（判断是否有 uid/user_id 决定账号归属）
- 会话样本（脱敏）
不修改原始加密库。
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import sqlite3
import struct
import tempfile
from Crypto.Cipher import AES

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"


def derive_mac_key(enc_key, salt):
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)


def decrypt_page(enc_key, page_data, pgno):
    iv = page_data[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + IV_SZ]
    if pgno == 1:
        encrypted = page_data[SALT_SZ: PAGE_SZ - RESERVE_SZ]
        dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(encrypted)
        return SQLITE_HDR + dec + b"\x00" * RESERVE_SZ
    enc = page_data[:PAGE_SZ - RESERVE_SZ]
    dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(enc)
    return dec + b"\x00" * RESERVE_SZ


def main():
    key_file = os.environ.get("TRAE_KEY_FILE", "decrypted_key.json")
    db_src = os.environ.get("APPDATA", "") + r"\Trae CN\ModularData\ai-agent\database.db"
    with open(key_file) as f:
        enc_key = bytes.fromhex(json.load(f)["enc_key"])
    size = os.path.getsize(db_src)
    total = size // PAGE_SZ
    out = os.path.join(tempfile.gettempdir(), "trae_dec_inspect.db")
    with open(db_src, "rb") as fin, open(out, "wb") as fout:
        for pgno in range(1, total + 1):
            page = fin.read(PAGE_SZ)
            if len(page) < PAGE_SZ:
                page += b"\x00" * (PAGE_SZ - len(page))
            fout.write(decrypt_page(enc_key, page, pgno))
    c = sqlite3.connect("file:" + out + "?mode=ro", uri=True)
    tables = [r[0] for r in c.execute("select name from sqlite_master where type='table' order by name")]
    print("=== 表清单 (%d) ===" % len(tables))
    for t in tables:
        try:
            n = c.execute('select count(*) from "%s"' % t).fetchone()[0]
        except Exception:
            n = "?"
        print("  %-32s %s" % (t, n))
    focus = ["chat_session", "chat_turn", "chat_message", "history_v2",
             "session_project", "todo_list", "uid_fusion_mapping", "user_configuration"]
    print("\n=== 关键表字段 ===")
    for t in focus:
        if t in tables:
            cols = [(r[1], r[2]) for r in c.execute('PRAGMA table_info("%s")' % t)]
            print("### %s" % t)
            print("   ", ", ".join("%s:%s" % (a, b) for a, b in cols))
    print("\n=== out=%s ===" % out)


if __name__ == "__main__":
    main()
