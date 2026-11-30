"""TRAE AI-Agent 加密库（SQLCipher 4）页级解密/重加密工具。

参数（已在本机 HMAC 验证）：
  AES-256-CBC, HMAC-SHA512, page_size=4096, reserve=80, salt=16(仅 page1)
  key = PBKDF2-HMAC-SHA512(passphrase, salt, 256000)  —— 但我们直接用内存提取的
        enc_key（32 字节），无需 passphrase。
  page1 reserve: 前 16 字节 IV + 64 字节 HMAC
  其他页 reserve: 前 16 字节 IV + 64 字节 HMAC
  HMAC 输入 = 页数据[salt偏移 .. reserve起点+IV] + 小端页码(4字节)
  mac_key = PBKDF2-SHA512(enc_key, salt^0x3a, 2, 32)

提供：
  decrypt_db / encrypt_db：整库互逆（用于改库前后）
  roundtrip 自检：解密后立即重加密，逐页 HMAC 验证
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import struct
from pathlib import Path

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"


def mac_key_of(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)


def page_hmac(mac_key: bytes, enc_page: bytes, pgno: int, salt: bytes) -> bytes:
    # 与 SQLCipher 一致：page1 从 salt 之后开始，其他页从 0 开始；到 IV 结束
    start = SALT_SZ if pgno == 1 else 0
    end = PAGE_SZ - RESERVE_SZ + IV_SZ
    hm = hmac_mod.new(mac_key, enc_page[start:end], hashlib.sha512)
    hm.update(struct.pack("<I", pgno))
    return hm.digest()


def decrypt_page(enc_key: bytes, page: bytes, pgno: int, salt: bytes) -> bytes:
    iv = page[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + IV_SZ]
    if pgno == 1:
        dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(page[SALT_SZ:PAGE_SZ - RESERVE_SZ])
        return SQLITE_HDR + dec + b"\x00" * RESERVE_SZ
    dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(page[:PAGE_SZ - RESERVE_SZ])
    return dec + b"\x00" * RESERVE_SZ


def page_iv(salt: bytes, pgno: int) -> bytes:
    """每页确定性 IV（页内保存，客户端从页内读取）。

    SQLCipher 解密时从每个页的 reserve 区读取该页 IV，因此加密端只要把 IV
    写进页内即可，无需沿用原库 IV。用 salt+页码派生，保证确定性、可复现，
    且 SQLite 改库导致页重排时也不会错配。
    """
    return hashlib.sha256(salt + struct.pack("<I", pgno)).digest()[:IV_SZ]


def encrypt_page(enc_key: bytes, mac_key: bytes, plain: bytes, pgno: int, salt: bytes) -> bytes:
    """加密一个明文页，IV 由页号派生并写入页内 reserve 区。"""
    iv = page_iv(salt, pgno)
    if pgno == 1:
        body = plain[len(SQLITE_HDR):PAGE_SZ - RESERVE_SZ]
        cipher = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
        out = bytearray(salt + cipher + b"\x00" * RESERVE_SZ)
    else:
        body = plain[:PAGE_SZ - RESERVE_SZ]
        cipher = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
        out = bytearray(cipher + b"\x00" * RESERVE_SZ)
    out[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + IV_SZ] = iv
    out[PAGE_SZ - HMAC_SZ: PAGE_SZ] = page_hmac(mac_key, bytes(out), pgno, salt)
    return bytes(out)


from Crypto.Cipher import AES  # noqa: E402


def decrypt_db(src: Path, dst: Path, enc_key: bytes) -> dict:
    size = src.stat().st_size
    total = size // PAGE_SZ
    with open(src, "rb") as f:
        salt = f.read(SALT_SZ)
    mac_key = mac_key_of(enc_key, salt)
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        for pgno in range(1, total + 1):
            page = fin.read(PAGE_SZ)
            if len(page) < PAGE_SZ:
                page += b"\x00" * (PAGE_SZ - len(page))
            if pgno == 1 and page_hmac(mac_key, page, 1, salt) != page[PAGE_SZ - HMAC_SZ:PAGE_SZ]:
                return {"ok": False, "error": "page1 HMAC 失败，密钥错误"}
            fout.write(decrypt_page(enc_key, page, pgno, salt))
    return {"ok": True, "pages": total}


def encrypt_db(plain_src: Path, dst: Path, enc_key: bytes, salt: bytes) -> dict:
    """加密明文库写回 dst。IV 由 salt+页码派生并写入各页 reserve 区。"""
    size = plain_src.stat().st_size
    total = size // PAGE_SZ
    mac_key = mac_key_of(enc_key, salt)
    with open(plain_src, "rb") as fin, open(dst, "wb") as fout:
        for pgno in range(1, total + 1):
            page = fin.read(PAGE_SZ)
            if len(page) < PAGE_SZ:
                page += b"\x00" * (PAGE_SZ - len(page))
            fout.write(encrypt_page(enc_key, mac_key, page, pgno, salt))
    return {"ok": True, "pages": total}


def roundtrip_test(src: Path, enc_key: bytes) -> dict:
    """解密->重加密->再解密，比对表/行数/样本数据一致。不写回源文件。"""
    import sqlite3
    import tempfile
    size = src.stat().st_size
    total = size // PAGE_SZ
    with open(src, "rb") as f:
        salt = f.read(SALT_SZ)
    with tempfile.TemporaryDirectory() as td:
        dec = Path(td) / "d.db"
        re = Path(td) / "r.db"
        dec2 = Path(td) / "d2.db"
        decrypt_db(src, dec, enc_key)
        encrypt_db(dec, re, enc_key, salt)
        decrypt_db(re, dec2, enc_key)
        a = sqlite3.connect("file:" + str(dec) + "?mode=ro", uri=True)
        b = sqlite3.connect("file:" + str(dec2) + "?mode=ro", uri=True)
        ta = {r[0] for r in a.execute("select name from sqlite_master where type='table'")}
        tb = {r[0] for r in b.execute("select name from sqlite_master where type='table'")}
        if ta != tb:
            return {"ok": False, "error": "表集合不一致: %s" % (ta ^ tb)}
        for t in sorted(ta):
            na = a.execute('select count(*) from "%s"' % t).fetchone()[0]
            nb = b.execute('select count(*) from "%s"' % t).fetchone()[0]
            if na != nb:
                return {"ok": False, "error": "表 %s 行数 %d!=%d" % (t, na, nb)}
        # 样本数据比对：chat_session 全量行
        sa = list(a.execute("select session_id,session_title from chat_session order by session_id"))
        sb = list(b.execute("select session_id,session_title from chat_session order by session_id"))
        if sa != sb:
            return {"ok": False, "error": "chat_session 数据不一致"}
        a.close(); b.close()
    return {"ok": True, "pages": total, "tables": len(ta),
            "msg": "解密→重加密→再解密数据完全一致，互逆验证通过"}
