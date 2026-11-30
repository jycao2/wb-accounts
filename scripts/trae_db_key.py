"""从 TRAE CN 进程内存提取 AI-Agent 数据库（SQLCipher 4）密钥。

用途：TRAE 的会话/任务正文存在 ModularData/ai-agent/database.db（SQLCipher 4
加密）。密钥在主键 AI-Agent 进程内存里，首次启动随机生成后不变。本脚本遍历
所有 Trae CN.exe 进程扫描内存中的 64-hex 模式，用数据库 page1 的 HMAC-SHA512
校验，找到真实 enc_key。仅读取进程内存，不修改任何东西。

来源：参考 Oh-My-Trae/trae-db-decrypt（MIT），改造为不依赖 ai_agent.dll 名称。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import json
import os
import re
import struct
import subprocess
import sys
import time

kernel32 = ctypes.windll.kernel32
MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("_pad1", wt.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_pad2", wt.DWORD),
    ]


def read_mem(h, addr, sz):
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[:n.value]
    return None


def enum_regions(h):
    regs = []
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFFFFFF:
        if kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == MEM_COMMIT and mbi.Protect in READABLE and 0 < mbi.RegionSize < 500 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def verify_enc_key(enc_key, db_page1):
    try:
        salt = db_page1[:SALT_SZ]
        mac_salt = bytes(b ^ 0x3A for b in salt)
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - 80 + 16]
        stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        return hm.digest() == stored_hmac
    except Exception:
        return False


def trae_pids():
    out = subprocess.check_output(
        'tasklist /FI "IMAGENAME eq Trae CN.exe" /FO CSV /NH',
        shell=True, text=True, errors="replace", timeout=10)
    pids = []
    for line in out.strip().split("\n"):
        parts = line.strip('"').split('","')
        if len(parts) >= 5:
            try:
                pid = int(parts[1])
                mem = int(parts[4].replace(",", "").replace(" K", "").strip() or "0")
                pids.append((pid, mem))
            except Exception:
                pass
    pids.sort(key=lambda x: x[1], reverse=True)  # 大内存进程优先（AI-Agent 常驻）
    return pids


def scan_pid(pid, db_page1, salt_hex):
    h = kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
    if not h:
        return None
    patterns = [
        re.compile(rb"x'([0-9a-fA-F]{64,192})'"),
        re.compile(rb"'([0-9a-fA-F]{64})'"),
        re.compile(rb"([0-9a-fA-F]{64})"),
    ]
    try:
        regions = enum_regions(h)
        for base, size in regions:
            data = read_mem(h, base, size)
            if not data:
                continue
            for pat in patterns:
                for m in pat.finditer(data):
                    hex_str = (m.group(1) if m.lastindex else m.group(0)).decode()
                    addr = base + m.start()
                    n = len(hex_str)
                    if n == 96:
                        key_hex, matched_salt = hex_str[:64], hex_str[64:]
                    elif n == 64:
                        key_hex, matched_salt = hex_str, salt_hex
                    elif n > 96 and n % 2 == 0:
                        key_hex, matched_salt = hex_str[:64], hex_str[-32:]
                    else:
                        continue
                    if matched_salt.lower() == salt_hex.lower():
                        enc_key = bytes.fromhex(key_hex)
                        if verify_enc_key(enc_key, db_page1):
                            return {"enc_key": key_hex, "address": hex(addr), "pid": pid}
        return None
    finally:
        kernel32.CloseHandle(h)


def main():
    db_path = os.environ.get(
        "APPDATA", "") + r"\Trae CN\ModularData\ai-agent\database.db"
    if not os.path.exists(db_path):
        print(json.dumps({"ok": False, "error": "database.db 不存在", "path": db_path}, ensure_ascii=False))
        sys.exit(1)
    with open(db_path, "rb") as f:
        page1 = f.read(PAGE_SZ)
    salt_hex = page1[:SALT_SZ].hex()
    pids = trae_pids()
    if not pids:
        print(json.dumps({"ok": False, "error": "没有运行中的 Trae CN 进程"}, ensure_ascii=False))
        sys.exit(1)
    t0 = time.time()
    for pid, mem in pids:
        print("扫描 PID %d (%dMB)..." % (pid, mem // 1024), file=sys.stderr)
        r = scan_pid(pid, page1, salt_hex)
        if r:
            result = {"ok": True, "db_path": db_path, "salt": salt_hex,
                      "enc_key": r["enc_key"], "address": r["address"], "pid": r["pid"],
                      "elapsed": round(time.time() - t0, 1)}
            print(json.dumps(result, ensure_ascii=False))
            return
    print(json.dumps({"ok": False, "error": "所有进程均未找到有效密钥",
                      "pids": [p for p, _ in pids]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
