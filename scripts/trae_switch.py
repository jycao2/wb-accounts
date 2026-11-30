#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TRAE 桌面端多账号切换 —— wb-accounts 的 TRAE 适配层。

原理（2026-11 在 Trae CN 上实测验证）：
  * 登录态在 %APPDATA%/<variant>/User/globalStorage/storage.json，
    键名 iCubeAuthInfo:// / iCubeServerData:// / iCubeEntitlementInfo:// 开头的条目。
  * iCubeAuthInfo://icube.cloudide 是 AES-128-CBC + SHA-512 校验的本地信封
    （"tc" 魔数 + base64），解密后为 JSON：token/refreshToken/userId/account/host/
    userRegion/过期时间。算法参考 MIT 项目 Trae-AutoCheckin 的公开协议，此处独立实现。
  * 切换 = 只替换上述登录键，不动 state.vscdb / 项目 / 会话 / 机器标识。
  * 签到与积分：POST {host}/trae/api/v2/ug/checkin_credits/{status,claim} 与
    /trae/api/v2/pay/ide_user_ent_usage，鉴权头 `Cloud-IDE-JWT <token>`，
    带 x-device-id（信封键名 icube-dc:<数字> 里的真实设备号）。

安全边界：
  * 快照经 crypto.seal（DPAPI）落盘，绑定当前 Windows 用户，不跨机器。
  * refreshToken 与签发设备强绑定（实测 20403 device not match），且服务端单设备
    单会话：在客户端登录新号会注销同设备旧号会话，旧号快照随之失效且无法用任何
    设备刷新——这是 TRAE 客户端+服务端联合限制，插件无法代登/绕过。故提供
    relogin：清登录态→打开客户端让用户手动登录→检测命中后自动采集回快照。
  * 输出一律脱敏，token 只进保险库不进日志。

命令：
  status                     当前登录态（脱敏）
  capture [--label 名字]     把当前登录态保存为保险库账号
  list                       保险库账号列表
  rename <id> <label> / remove <id>
  switch <id> [--close-running] [--relaunch] [--dry-run]
  open                       启动客户端
  credits [id|current]       查积分余额
  checkin [id|current] status|claim   签到状态 / 领取
  relogin <id>               一键重新登录：清空现场登录态→打开客户端让用户登录该号
                             （挂 pending 标记，面板轮询 reloglin-check 自动采集）
  relogin-check              检查重新登录是否完成；完成则自动 capture 回快照
"""
from __future__ import annotations

import base64
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wb_crypto as crypto  # noqa: E402  保险库 seal/unseal（DPAPI）

HOME = Path(os.environ.get("WB_ACCOUNTS_HOME",
                           Path.home() / ".workbuddy" / "wb-accounts"))
TRAE_DIR = HOME / "trae"
VAULT_FILE = TRAE_DIR / "accounts.json"
BACKUP_FILE = TRAE_DIR / "last-switch-backup.json"
STATE_FILE = TRAE_DIR / "state.json"

STORAGE_KEY = "iCubeAuthInfo://icube.cloudide"
LOGIN_PREFIXES = ("iCubeAuthInfo://", "iCubeServerData://", "iCubeEntitlementInfo://")

# 各变体：数据目录名（%APPDATA% 下）与可执行文件候选
VARIANTS = {
    "cn": {"name": "Trae CN",
           "roaming": "Trae CN",
           "exes": ["Trae CN.exe", "Trae.exe"],
           "exe_dirs": [r"D:\Trae CN", r"C:\Program Files\Trae CN",
                        r"%LOCALAPPDATA%\Programs\Trae CN"]},
    "intl": {"name": "Trae (国际版)",
             "roaming": "Trae",
             "exes": ["Trae.exe"],
             "exe_dirs": [r"%LOCALAPPDATA%\Programs\Trae"]},
    "solo-cn": {"name": "TRAE SOLO CN",
                "roaming": "TRAE SOLO CN",
                "exes": ["TRAE SOLO CN.exe", "Trae CN.exe"],
                "exe_dirs": [r"%LOCALAPPDATA%\Programs\TRAE SOLO CN",
                             r"D:\TRAE SOLO CN"]},
}

# ---------------------------------------------------------------------------
# 纯标准库 AES-128-CBC 解密（独立实现）
# ---------------------------------------------------------------------------
_SBOX = None
_INV = None


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = ((a << 1) ^ 0x1B) & 255 if hi else (a << 1) & 255
        b >>= 1
    return p


def _sbox():
    global _SBOX, _INV
    if _SBOX is not None:
        return _SBOX
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    box = [0] * 256
    for i in range(256):
        x = inv[i] if i else 0
        s = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 255
            s ^= x
        box[i] = s ^ 0x63
    _SBOX = box
    _INV = [0] * 256
    for i, v in enumerate(box):
        _INV[v] = i
    return _SBOX


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 255 if a & 0x100 else a


def _expand(key: bytes):
    """AES-128 轮密钥展开，44 个 word（每个 4 字节，word i = 列 i）。"""
    sbox = _sbox()
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [sbox[t[1]], sbox[t[2]], sbox[t[3]], sbox[t[0]]]
            t[0] ^= rcon[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _inv_shift_sub(s: list[int]) -> list[int]:
    """InvShiftRows + InvSubBytes（列主序：index i = 列 i//4, 行 i%4）。"""
    _sbox()  # 确保 _INV 已构建
    inv = _INV
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[c * 4 + r] = inv[s[((c - r) % 4) * 4 + r]]
    return out


def _inv_mix(s: list[int]) -> list[int]:
    """InvMixColumns（列主序）。"""

    def g(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = ((a << 1) ^ 0x1B) & 255 if hi else (a << 1) & 255
            b >>= 1
        return p

    out = []
    for c in range(4):
        a0, a1, a2, a3 = s[c * 4:c * 4 + 4]
        out += [g(a0, 14) ^ g(a1, 11) ^ g(a2, 13) ^ g(a3, 9),
                g(a0, 9) ^ g(a1, 14) ^ g(a2, 11) ^ g(a3, 13),
                g(a0, 13) ^ g(a1, 9) ^ g(a2, 14) ^ g(a3, 11),
                g(a0, 11) ^ g(a1, 13) ^ g(a2, 9) ^ g(a3, 14)]
    return out


def _ark(s: list[int], w, word: int) -> list[int]:
    return [s[i] ^ w[word + i // 4][i % 4] for i in range(16)]


def _sub_shift(s: list[int]) -> list[int]:
    """SubBytes + ShiftRows（列主序，_inv_shift_sub 的逆）。"""
    box = _sbox()
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[((c - r) % 4) * 4 + r] = box[s[c * 4 + r]]
    return out


def _mix(s: list[int]) -> list[int]:
    """MixColumns（列主序，_inv_mix 的逆）。"""

    def g(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = ((a << 1) ^ 0x1B) & 255 if hi else (a << 1) & 255
            b >>= 1
        return p

    out = []
    for c in range(4):
        a0, a1, a2, a3 = s[c * 4:c * 4 + 4]
        out += [g(a0, 2) ^ g(a1, 3) ^ a2 ^ a3,
                a0 ^ g(a1, 2) ^ g(a2, 3) ^ a3,
                a0 ^ a1 ^ g(a2, 2) ^ g(a3, 3),
                g(a0, 3) ^ a1 ^ a2 ^ g(a3, 2)]
    return out


def aes128_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """标准 AES-128-CBC 解密（InvCipher 顺序）。"""
    w = _expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        blk = data[off:off + 16]
        s = _ark(list(blk), w, 40)
        for r in range(9, 0, -1):
            s = _inv_shift_sub(s)
            s = _ark(s, w, 4 * r)
            s = _inv_mix(s)
        s = _inv_shift_sub(s)
        s = _ark(s, w, 0)
        out += bytes(a ^ b for a, b in zip(s, prev))
        prev = blk
    return bytes(out)


def _decrypt_envelope(b64: str) -> bytes:
    """解开 iCubeAuthInfo 信封：6 字节头 + 32 字节摘要区 + 密文。

    key/iv = sha512(sha512(buf[6:38]) + SALT)；明文去 64 字节头再去 PKCS7/零填充。
    """
    import hashlib
    buf = base64.b64decode(b64)
    if buf[:2] != b"tc":
        raise ValueError("信封魔数不符（非 tc）")
    h = hashlib.sha512(buf[6:38]).digest()
    fh = hashlib.sha512(h + _SALT).digest()
def _decrypt_envelope_parts(b64: str) -> dict:
    """解开信封并保留结构：meta（key 派生因子）/ 64 字节明文头 / JSON 载荷。"""
    import hashlib
    buf = base64.b64decode(b64)
    if buf[:2] != b"tc":
        raise ValueError("信封魔数不符（非 tc）")
    h = hashlib.sha512(buf[6:38]).digest()
    fh = hashlib.sha512(h + _SALT).digest()
    pt = aes128_cbc_decrypt(fh[:16], fh[16:32], buf[38:])
    pad = pt[-1] if pt else 0
    body = pt[64:]
    if 1 <= pad <= 16:
        body = body[:-pad]
    else:
        body = body.rstrip(b"\x00").rstrip()
    return {"meta": buf[:38], "header": pt[:64], "json": body}


def _decrypt_envelope(b64: str) -> bytes:
    return _decrypt_envelope_parts(b64)["json"]


def aes128_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """标准 AES-128-CBC 加密 + PKCS7 填充（Cipher 顺序，与解密互逆）。"""
    w = _expand(key)
    pad = 16 - len(data) % 16
    data = data + bytes([pad]) * pad
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        s = [a ^ b for a, b in zip(data[off:off + 16], prev)]
        s = _sub_shift(_ark(s, w, 0))
        for r in range(1, 10):
            s = _mix(s)
            s = _ark(s, w, 4 * r)
            s = _sub_shift(s)
        blk = bytes(_ark(s, w, 40))
        out += blk
        prev = blk
    return bytes(out)


def _encrypt_envelope(meta: bytes, header: bytes, payload: bytes) -> str:
    """按原信封 meta（含 key 派生因子）重建信封，客户端可正常解开。"""
    import hashlib
    h = hashlib.sha512(meta[6:38]).digest()
    fh = hashlib.sha512(h + _SALT).digest()
    ct = aes128_cbc_encrypt(fh[:16], fh[16:32], header + payload)
    return base64.b64encode(meta + ct).decode("ascii")


def rebuild_auth_envelope(old_b64: str, new_auth: dict) -> str:
    """用轮换后的新令牌 JSON 重建登录信封（保留 meta 与明文头）。"""
    parts = _decrypt_envelope_parts(old_b64)
    payload = json.dumps(new_auth, ensure_ascii=False).encode("utf-8")
    return _encrypt_envelope(parts["meta"], parts["header"], payload)


# SALT 来自客户端公开常量（A/B 两组按位异或），参考 MIT Trae-AutoCheckin
_SALT_A = bytes([82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251,
                 124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203,
                 84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78,
                 8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37])
_SALT_B = bytes([31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95,
                 96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239,
                 160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
                 23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125])
_SALT = bytes(a ^ b for a, b in zip(_SALT_A, _SALT_B))

# ---------------------------------------------------------------------------
# 变体定位
# ---------------------------------------------------------------------------


def _expand_env(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p)))


def detect_variant(variant: str | None = None) -> dict:
    """返回 {"id","name","roaming","storage","exe"}；找不到抛 SystemExit。"""
    order = [variant] if variant else ["cn", "intl", "solo-cn"]
    for vid in order:
        spec = VARIANTS.get(vid)
        if not spec:
            continue
        root = Path(os.environ.get("APPDATA", "")) / spec["roaming"]
        storage = root / "User" / "globalStorage" / "storage.json"
        if not storage.is_file():
            continue
        exe = None
        for d in spec["exe_dirs"]:
            for name in spec["exes"]:
                cand = _expand_env(d) / name
                if cand.is_file():
                    exe = cand
                    break
            if exe:
                break
        return {"id": vid, "name": spec["name"], "roaming": spec["roaming"],
                "storage": storage, "exe": exe}
    raise SystemExit(json.dumps({"ok": False, "error":
                      "未找到 TRAE 客户端数据目录（Trae CN / Trae / TRAE SOLO CN）"},
                      ensure_ascii=False))


def read_storage(storage: Path) -> dict:
    return json.loads(storage.read_text(encoding="utf-8"))


def write_storage(storage: Path, data: dict) -> None:
    tmp = storage.with_suffix(".json.wbtmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, storage)


def login_keys(data: dict) -> dict:
    return {k: v for k, v in data.items() if k.startswith(LOGIN_PREFIXES)}


def device_id(data: dict) -> str:
    for k in data:
        if k.startswith("iCubeAuthInfo://icube-dc:"):
            did = k.split(":", 2)[-1].strip()
            if re.fullmatch(r"\d{12,20}", did):
                return did
    return ""


def decrypt_auth(auth_b64: str) -> dict:
    return json.loads(_decrypt_envelope(auth_b64.strip()).decode("utf-8", "replace"))


def client_running(exe_name_list: list[str]) -> list[int]:
    pids = []
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                             text=True, timeout=10).stdout or ""
        for line in out.splitlines():
            for name in exe_name_list:
                if line.startswith('"%s"' % name):
                    pids.append(int(line.split('","')[1].replace('"', "")))
    except Exception:
        pass
    return pids


def close_client(exe_name_list: list[str]) -> bool:
    ok = True
    for name in exe_name_list:
        r = subprocess.run(["taskkill", "/IM", name], capture_output=True, text=True)
        if r.returncode not in (0, 128):
            ok = False
    time.sleep(2)
    return ok and not client_running(exe_name_list)


# ---------------------------------------------------------------------------
# 保险库
# ---------------------------------------------------------------------------


def load_vault() -> dict:
    if not VAULT_FILE.is_file():
        return {"accounts": {}, "current": None}
    return json.loads(crypto.unseal(VAULT_FILE.read_bytes()).decode("utf-8"))


def save_vault(v: dict) -> None:
    TRAE_DIR.mkdir(parents=True, exist_ok=True)
    VAULT_FILE.write_bytes(crypto.seal(json.dumps(v, ensure_ascii=False).encode("utf-8")))


def _acc_id(uid: str) -> str:
    return "trae-" + (uid or uuid.uuid4().hex)[:8]


def capture_current(variant: str | None, label: str) -> dict:
    det = detect_variant(variant)
    data = read_storage(det["storage"])
    keys = login_keys(data)
    if STORAGE_KEY not in keys:
        return {"ok": False, "error": "当前未登录（storage.json 无登录信封），先在 TRAE 里登录"}
    auth = decrypt_auth(keys[STORAGE_KEY])
    uid = str(auth.get("userId") or "")
    if not uid:
        return {"ok": False, "error": "登录信封解析成功但没有 userId"}
    aid = _acc_id(uid)
    vault = load_vault()
    vault["accounts"][aid] = {
        "id": aid, "label": label or (auth.get("account") or {}).get("name") or aid,
        "variant": det["id"], "uid": uid,
        "email": str((auth.get("account") or {}).get("email") or ""),
        "device_id": device_id(data),
        "host": auth.get("host") or "",
        "region": (auth.get("userRegion") or {}).get("region") if isinstance(
            auth.get("userRegion"), dict) else auth.get("userRegion") or "",
        "refresh_expired_at": str(auth.get("refreshExpiredAt") or ""),
        "captured_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "keys": keys,
    }
    vault["current"] = aid
    save_vault(vault)
    return {"ok": True, "id": aid, "label": vault["accounts"][aid]["label"],
            "refresh_expired_at": vault["accounts"][aid]["refresh_expired_at"]}


def resolve_account(ref: str) -> tuple[dict, dict]:
    """返回 (vault, account)。ref 可为账号 id / 'current' / 空。"""
    vault = load_vault()
    if ref in ("", "current", None):
        aid = vault.get("current")
        if not aid or aid not in vault["accounts"]:
            raise SystemExit(json.dumps({"ok": False, "error":
                "保险库里没有「当前账号」记录，先 capture"}, ensure_ascii=False))
        return vault, vault["accounts"][aid]
    acc = vault["accounts"].get(ref)
    if not acc:
        raise SystemExit(json.dumps({"ok": False, "error": "账号不存在：%s" % ref},
                                    ensure_ascii=False))
    return vault, acc


def token_of(acc: dict) -> dict:
    auth = decrypt_auth(acc["keys"][STORAGE_KEY])
    return {"token": auth.get("token") or "", "host": acc.get("host") or auth.get("host"),
            "device_id": acc.get("device_id") or "", "region": acc.get("region") or "CN"}


# ---------------------------------------------------------------------------
# 设备证明（ECDSA P-256）与 refreshToken 刷新
# ---------------------------------------------------------------------------

_P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_P256_A = _P256_P - 3
_P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
_P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) if p1 == p2
           else (y2 - y1) * pow(x2 - x1, -1, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    return (x3, (lam * (x1 - x3) - y1) % _P256_P)


def _ec_mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _ec_add(r, pt)
        pt = _ec_add(pt, pt)
        k >>= 1
    return r


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def _der_tlv(buf: bytes, i: int):
    tag = buf[i]
    i += 1
    n = buf[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def _ec_scalar(pem: str) -> int:
    """SEC1 EC PRIVATE KEY PEM → 私钥标量 d。"""
    der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
    _, body, _ = _der_tlv(der, 0)           # SEQUENCE
    _, _, i = _der_tlv(body, 0)             # version
    _, v, _ = _der_tlv(body, i)             # privateKey OCTET STRING
    return int.from_bytes(v, "big")


def ec_sign_p256(pem: str, msg: bytes) -> str:
    """ECDSA P-256/SHA-256 签名，base64(DER)，低 s 归一化（与客户端一致）。"""
    import hashlib
    d = _ec_scalar(pem)
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = int.from_bytes(os.urandom(32), "big") % (_P256_N - 1) + 1
        r = _ec_mul(k, (_P256_GX, _P256_GY))[0] % _P256_N
        if not r:
            continue
        s = pow(k, -1, _P256_N) * (z + r * d) % _P256_N
        if not s:
            continue
        if s > _P256_N // 2:
            s = _P256_N - s
        der = b"\x30" + bytes([len(_der_int(r) + _der_int(s))]) + _der_int(r) + _der_int(s)
        return base64.b64encode(der).decode("ascii")


def device_keys(variant: str | None = None) -> dict | None:
    """从本机 storage.json 的 icube-dc 信封解出设备密钥（设备级，与账号无关）。"""
    try:
        det = detect_variant(variant)
        data = read_storage(det["storage"])
        did = device_id(data)
        env = data.get("iCubeAuthInfo://icube-dc:%s" % did)
        if not env:
            return None
        dev = json.loads(_decrypt_envelope(env).decode("utf-8"))
        priv = (dev.get("privateKeyPEM") or "").strip()
        pub = (dev.get("publicKeyPEM") or "").strip()
        if not (priv and pub):
            return None
        return {"device_id": did, "priv": priv, "pub": pub,
                "machine_id": (data.get("telemetry.machineId") or "").strip()}
    except Exception:  # noqa: BLE001
        return None


def refresh_login(refresh_token: str, host: str, region: str,
                  keys: dict) -> tuple[str, str, str]:
    """用 refreshToken（v3 设备证明）换新 accessToken；refreshToken 同时轮换。

    返回 (new_token, new_refresh_token, err)；成功时 err 为 "ok"。
    注意：refreshToken 是轮换链，成功后旧值立即作废，必须回写快照。
    """
    if not keys:
        return "", "", "缺少设备密钥（本机 TRAE 未登录过任何账号）"
    path = "/trae/api/v3/oauth/ExchangeToken"
    base = ("https://api.trae.com.cn" if (region or "").upper() != "CN"
            else "https://api.trae.cn").rstrip("/")
    ts = int(time.time())
    nonce = os.urandom(16).hex()
    for cid, pcode in (("ono9krqynydwx5", "IDE_PC"), ("en1oxy7wnw8j9n", "IDE_PC"),
                       ("en1oxy7wnw8j9n", "SOLO_PC")):
        canon = "\n".join(["POST", path, cid, refresh_token, str(ts), nonce])
        proof = {"Timestamp": ts, "Nonce": nonce,
                 "Signature": ec_sign_p256(keys["priv"], canon.encode("utf-8"))}
        info = {"DeviceID": keys["device_id"], "MachineID": keys["machine_id"],
                "PlatformCode": pcode, "DeviceType": "PC", "DeviceName": "PC",
                "DeviceModel": "", "ClientVersion": "1.107.1",
                "DevicePublicKey": keys["pub"], "DeviceBrand": "", "DeviceCPU": "",
                "OSInfo": "Windows", "OSVersion": "10"}
        body = json.dumps({"ClientID": cid, "ClientSecret": "",
                           "RefreshToken": refresh_token, "DeviceInfo": info,
                           "DeviceProof": proof, "IDEVersion": "1.107.1"})
        req = urllib.request.Request(base + path, data=body.encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("x-cloudide-token", "")
        req.add_header("User-Agent", "Trae/1.107.1")
        try:
            r = urllib.request.urlopen(req, timeout=25)
            res = (json.loads(r.read().decode()) or {}).get("Result") or {}
            nt, nrt = res.get("Token") or "", res.get("RefreshToken") or ""
            if nt and nrt:
                return nt, nrt, "ok"
            return "", "", "响应缺少 Token/RefreshToken 字段"
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            code = ""
            try:
                code = (((json.loads(txt).get("ResponseMetadata") or {})
                         .get("Error") or {}).get("Code")) or ""
            except Exception:  # noqa: BLE001
                pass
            if code == "20101":
                return "", "", ("refreshToken 已失效（客户端登录其他账号时该会话被注销，"
                                "或已被轮换）——回 TRAE 登录此账号后重新登记")
            if code in ("10101", "20403"):
                continue  # 换下一组 ClientID×产品线再试
            return "", "", "刷新失败 code=%s http=%s" % (code or "?", e.code)
        except Exception as e:  # noqa: BLE001
            return "", "", "%s: %s" % (type(e).__name__, e)
    return "", "", "所有 ClientID 组合均被拒（token 与客户端产品线不匹配）"


# ---------------------------------------------------------------------------
# 统一调用入口：当前号读活数据，其他号过期自动刷新并回写快照
# ---------------------------------------------------------------------------


def _auth_err(d: dict) -> bool:
    return d.get("code") in (4014, 401, 403) or d.get("http") in (401, 403)


def _live_keys(variant: str | None) -> dict | None:
    try:
        det = detect_variant(variant)
    except SystemExit:
        return None
    try:
        keys = login_keys(read_storage(det["storage"]))
    except Exception:  # noqa: BLE001
        return None
    return keys if STORAGE_KEY in keys else None


def call_acc(vault: dict, acc: dict, kind: str, claim: bool = False,
             variant: str | None = None) -> dict:
    """积分 / 签到统一入口。

    - 该号是客户端当前登录号：直接读 storage.json 活信封（客户端自己维护
      refreshToken 轮换链，快照可能已落后）；活信封与快照不同时回写快照。
    - 其他号：用快照令牌调用；遇到 4014 用 refreshToken 走 v3 设备签名刷新，
      成功后重建登录信封回写快照（轮换链的新节点必须落在咱们这里）。
    """
    keys = _live_keys(variant)
    live_auth = None
    if keys:
        try:
            live_auth = decrypt_auth(keys[STORAGE_KEY])
        except Exception:  # noqa: BLE001
            live_auth = None
    live_uid = str((live_auth or {}).get("userId") or "")
    is_current = bool(live_uid) and live_uid == str(acc.get("uid"))

    if is_current:
        # 快照同步活信封（客户端轮换过 RT 时快照保持最新）
        if keys[STORAGE_KEY] != acc["keys"].get(STORAGE_KEY):
            acc["keys"][STORAGE_KEY] = keys[STORAGE_KEY]
            acc["captured_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            try:
                acc["refresh_expired_at"] = str(live_auth.get("refreshExpiredAt")
                                                or acc.get("refresh_expired_at"))
            except Exception:  # noqa: BLE001
                pass
            save_vault(vault)
        t = {"token": live_auth.get("token") or "",
             "host": acc.get("host") or live_auth.get("host") or "",
             "device_id": acc.get("device_id") or "", "region": acc.get("region") or "CN"}
    else:
        t = token_of(acc)

    fn = (lambda tt: api_credits(tt)) if kind == "credits" \
        else (lambda tt: api_checkin(tt, claim))
    r = fn(t)
    if not _auth_err(r):
        return r

    # 需要刷新；当前登录号且客户端正在运行时不抢链（让客户端自己续期）
    if is_current:
        spec = VARIANTS.get(acc.get("variant"), {})
        if client_running(spec.get("exes", [])):
            r["error"] = "登录态已过期且 TRAE 正在运行：打开一次 TRAE 让它自行续期后重试"
            return r
    auth = decrypt_auth(acc["keys"][STORAGE_KEY])
    rt = auth.get("refreshToken") or ""
    if not rt:
        r["error"] = r.get("message") or "登录态失效且快照里没有 refreshToken"
        return r
    nt, nrt, err = refresh_login(rt, t.get("host") or "", t.get("region"), device_keys(variant))
    if err != "ok":
        r["error"] = err
        return r
    new_auth = dict(auth)
    new_auth["token"] = nt
    new_auth["refreshToken"] = nrt
    acc["keys"][STORAGE_KEY] = rebuild_auth_envelope(acc["keys"][STORAGE_KEY], new_auth)
    save_vault(vault)
    t2 = dict(t, token=nt)
    r2 = fn(t2)
    r2["refreshed"] = True
    return r2


# ---------------------------------------------------------------------------
# 官方 API（固定官方域名，不跟随重定向）
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def api_post(t: dict, path: str, body: dict, timeout: int = 20) -> dict:
    url = t["host"].rstrip("/") + path
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Cloud-IDE-JWT " + t["token"])
    req.add_header("X-User-Region", t.get("region") or "CN")
    req.add_header("User-Agent", "Trae/2.0.0")
    req.add_header("x-device-id", t["device_id"] or uuid.uuid4().hex)
    req.add_header("x-device-type", "IDE_PC")
    req.add_header("x-os-version", "Windows 10")
    req.add_header("x-app-version", "2.0.0")
    try:
        r = _opener.open(req, timeout=timeout)
        return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {"ok": False, "http": e.code}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}


def api_credits(t: dict) -> dict:
    intl = (t.get("region") or "").upper() not in ("CN", "")
    path = "/trae/api/v1/pay/ide_user_ent_usage" if intl else \
           "/trae/api/v2/pay/ide_user_ent_usage"
    d = api_post(t, path, {"require_usage": True} if intl else
                 {"require_usage": True, "req_source": 1})
    if d.get("http") or d.get("error"):
        return {"ok": False, "error": d.get("error") or ("HTTP %s" % d.get("http"))}
    code = d.get("code")
    if code not in (0, None):
        return {"ok": False, "code": code, "error": d.get("message") or "查询失败（code %s）" % code}
    bal = d.get("total_balance")
    usage = d.get("usage_summary") or {}
    return {"ok": True, "balance": bal,
            "consumed": usage.get("consumed_amount"),
            "quota": usage.get("total_amount"),
            "ratio": usage.get("consumption_ratio")}


def api_checkin(t: dict, claim: bool) -> dict:
    path = "/trae/api/v2/ug/checkin_credits/%s" % ("claim" if claim else "status")
    d = api_post(t, path, {"req_source": 1})
    code = d.get("code")
    out = {"ok": code == 0, "code": code, "message": d.get("message") or "",
           "checked_in": d.get("checked_in"), "credits": d.get("credits")}
    if code in (9004, 9095):
        out.update(ok=True, checked_in=True, message="今日已签")
    elif code == 9074:
        out.update(ok=False, message="限流（9074），稍后再试")
    elif code == 4014:
        out.update(ok=False, checked_in=None, message="登录态失效")
    elif code in (1001, 1002):
        out.update(ok=False, checked_in=None, message="登录态失效：回 TRAE 重新登录后重新 capture")
    return out


# ---------------------------------------------------------------------------
# 切换
# ---------------------------------------------------------------------------


def _launch_exe(exe: Path) -> None:
    """拉起 TRAE 客户端。

    关键：剥掉 ELECTRON_RUN_AS_NODE / NODE_OPTIONS 再启动。本插件常驻在
    Electron 宿主（如 WorkBuddy 终端/面板）里，进程会继承
    ELECTRON_RUN_AS_NODE=1，若原样传给 Trae CN.exe，客户端会被当成纯
    Node 解释器启动并在写日志前静默退出——表现为「切换成功但 TRAE 起不来」。
    """
    env = dict(os.environ)
    for k in ("ELECTRON_RUN_AS_NODE", "NODE_OPTIONS"):
        env.pop(k, None)
    subprocess.Popen([str(exe)], cwd=str(exe.parent), env=env,
                     creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))


def do_switch(ref: str, close_running: bool = False, relaunch: bool = False,
              dry_run: bool = False, sync_tasks: bool = False,
              sync_ids=None, sync_overwrite: bool = False) -> dict:
    vault, acc = resolve_account(ref)
    det = detect_variant(acc.get("variant"))
    spec = VARIANTS[det["id"]]
    # 任务继承：切换前（TRAE 仍运行）提取数据库密钥，关闭后密钥即从内存消失。
    sync_key = None
    if sync_tasks and not dry_run:
        try:
            import trae_tasks as TT
            sync_key = TT._get_key()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": "任务继承：无法提取 TRAE 数据库密钥（请确认 "
                    "TRAE 正在运行）：%s: %s" % (type(e).__name__, e)}
    # 切换前预检：目标快照必须能换出有效会话，否则切过去 TRAE 会判为登出、
    # 清掉登录键，现场直接报废。预检复用 call_acc（credits）：目标号只是 AT
    # 过期时会被顺手续期救活；已失效（1001/1002/4014 等）则拒绝切换。
    # 网络类失败（无 code 的错误）不阻断切换，可用性优先。
    if not dry_run:
        pre = call_acc(vault, acc, "credits")
        if not pre.get("ok") and (pre.get("code") in (1001, 1002)
                                  or _auth_err(pre)):
            return {"ok": False, "code": pre.get("code"),
                    "error": "该账号的登录凭据已失效，切过去会被 TRAE 判为登出、"
                             "清掉登录键。请先在 TRAE 客户端登录该账号，再回面板"
                             "重新「采集」登记一次。"}
    running = client_running(spec["exes"])
    if running and not dry_run and not close_running:
        return {"ok": False, "error": "TRAE 正在运行（PID %s）。先退出客户端，"
                "或带 --close-running" % ",".join(map(str, running[:5]))}
    if dry_run:
        return {"ok": True, "dry_run": True, "running": bool(running),
                "storage": str(det["storage"]), "exe": str(det["exe"] or ""),
                "target": acc["id"], "keys_n": len(acc["keys"])}
    if running and not close_client(spec["exes"]):
        return {"ok": False, "error": "无法正常退出 TRAE 客户端，已中止（不强制杀进程）"}

    data = read_storage(det["storage"])
    # 切走前回采：客户端运行期间可能轮换过 refreshToken，把现场最新登录键
    # 同步回保险库，避免切走后快照里的 RT 链作废（这对将来再切回来至关重要）
    from_uid = ""
    try:
        keys_now = login_keys(data)
        if STORAGE_KEY in keys_now:
            auth_now = decrypt_auth(keys_now[STORAGE_KEY])
            live_uid = str(auth_now.get("userId") or "")
            from_uid = live_uid
            aid_now = _acc_id(live_uid)
            old = vault["accounts"].get(aid_now)
            if old is not None and old.get("keys") != keys_now:
                old["keys"] = keys_now
                old["captured_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                save_vault(vault)
    except Exception:  # noqa: BLE001  回采失败不阻断切换
        pass
    # 回滚备份：现场登录键（加密落盘）
    TRAE_DIR.mkdir(parents=True, exist_ok=True)
    backup = {"storage": str(det["storage"]), "keys": login_keys(data),
              "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    BACKUP_FILE.write_bytes(crypto.seal(json.dumps(backup, ensure_ascii=False)
                                        .encode("utf-8")))
    # 写入目标登录键（先移除现场全部登录键，再整块替换）
    for k in [k for k in data if k.startswith(LOGIN_PREFIXES)]:
        del data[k]
    data.update(acc["keys"])
    write_storage(det["storage"], data)
    # 回读核验
    if login_keys(read_storage(det["storage"])) != acc["keys"]:
        for k in [k for k in data if k.startswith(LOGIN_PREFIXES)]:
            del data[k]
        data.update(backup["keys"])
        write_storage(det["storage"], data)
        return {"ok": False, "error": "写入后核验失败，已回滚现场登录态"}
    vault["current"] = acc["id"]
    save_vault(vault)

    # 任务继承：TRAE 已关闭，安全改库。把现场号(from_uid)的会话复制到目标号。
    sync_result = None
    if sync_tasks and sync_key:
        try:
            import trae_tasks as TT
            to_uid = str(acc.get("uid") or "")
            if not from_uid or from_uid == to_uid:
                sync_result = {"ok": False, "error": "源/目标账号相同或未识别现场账号，跳过任务继承"}
            else:
                sync_result = TT.sync_copy(from_uid, to_uid,
                                           selection=sync_ids, overwrite=sync_overwrite,
                                           key=sync_key)
        except Exception as e:  # noqa: BLE001  任务继承失败不回滚登录态切换
            sync_result = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}

    launched = False
    if relaunch and det["exe"]:
        _launch_exe(det["exe"])
        launched = True
    out = {"ok": True, "switched_to": acc["id"], "label": acc["label"],
           "rolled_back": False, "relaunched": launched,
           "note": "备份已存 %s（加密）" % BACKUP_FILE.name}
    if sync_result is not None:
        out["task_sync"] = sync_result
    return out


# ---------------------------------------------------------------------------
# 输出（脱敏）与 CLI
# ---------------------------------------------------------------------------


def _mask(s, n=4):
    s = str(s or "")
    return (s[:n] + "…") if len(s) > n else s


def cmd_status(variant: str | None) -> dict:
    det = detect_variant(variant)
    data = read_storage(det["storage"])
    keys = login_keys(data)
    out = {"ok": True, "variant": det["id"], "name": det["name"],
           "storage": str(det["storage"]), "exe": str(det["exe"] or ""),
           "logged_in": STORAGE_KEY in keys,
           "device_id": _mask(device_id(data)),
           "running": bool(client_running(VARIANTS[det["id"]]["exes"]))}
    if out["logged_in"]:
        auth = decrypt_auth(keys[STORAGE_KEY])
        out.update({
            "uid": _mask(auth.get("userId"), 6),
            "account": _mask((auth.get("account") or {}).get("email") or "", 3),
            "nickname": (auth.get("account") or {}).get("name") or "",
            "token_expired_at": str(auth.get("expiredAt") or ""),
            "refresh_expired_at": str(auth.get("refreshExpiredAt") or ""),
        })
    return out


def _load_pending() -> dict:
    """读取「等待用户在客户端重新登录」的任务标记。"""
    try:
        if STATE_FILE.is_file():
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        pass
    return {}


def _save_pending(p: dict) -> None:
    TRAE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")


def _clear_pending() -> None:
    try:
        STATE_FILE.unlink()
    except FileNotFoundError:
        pass


def do_relogin(ref: str) -> dict:
    """一键重新登录：清空现场登录态 → 拉起 TRAE 让用户登录目标号 → 挂 pending。

    TRAE 的登录必须用户在客户端手动完成（扫码 / 账号密码），插件无法代登。
    这里把能自动化的部分做完：关闭客户端、清空本机登录键（让 TRAE 显示未登录、
    可以登录任意号）、记录目标账号，然后打开授权窗口。面板随后轮询
    `relogin-check`，检测到活信封 uid 变成目标号即自动采集回快照。
    """
    vault, acc = resolve_account(ref)
    det = detect_variant(acc.get("variant"))
    spec = VARIANTS[det["id"]]

    # 关闭客户端，避免它在我们清空登录键后把内存里的旧态写回
    if client_running(spec["exes"]):
        close_client(spec["exes"])

    # 备份现场登录键（万一用户放弃登录，可恢复）
    data = read_storage(det["storage"])
    TRAE_DIR.mkdir(parents=True, exist_ok=True)
    backup = {"storage": str(det["storage"]), "keys": login_keys(data),
              "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    BACKUP_FILE.write_bytes(crypto.seal(json.dumps(backup, ensure_ascii=False)
                                        .encode("utf-8")))

    # 清空本机登录键：iCubeAuthInfo / iCubeServerData / iCubeEntitlementInfo
    # 保留设备号 icube-dc 信封（设备身份与账号无关，客户端需要它）
    for k in [k for k in data if k.startswith(LOGIN_PREFIXES) and "icube-dc" not in k]:
        del data[k]
    write_storage(det["storage"], data)

    # 挂 pending：目标账号 id + 完整 uid，供面板轮询检测
    _save_pending({"id": acc["id"], "uid": str(acc.get("uid") or ""),
                   "label": acc.get("label") or "", "started_at": int(time.time()),
                   "variant": det["id"]})

    # 拉起授权窗口
    launched = False
    if det["exe"]:
        _launch_exe(det["exe"])
        launched = True
    return {"ok": True, "id": acc["id"], "label": acc.get("label"),
            "target_uid": _mask(str(acc.get("uid") or ""), 6),
            "launched": launched,
            "note": "已打开 TRAE，请在客户端登录「%s」；登录后面板会自动采集"
                    % (acc.get("label") or "该账号")}


def cmd_relogin_check(variant: str | None = None) -> dict:
    """检查重新登录是否完成：活信封 uid == pending 目标 → 自动采集并清 pending。

    返回 state: pending / done / idle / mismatch。
    - pending：尚未登录目标号（或 TRAE 未登录）
    - done：已检测到目标号并采集成功
    - mismatch：活信封是另一个号（用户登错了），提示但不清除，等用户改登
    """
    p = _load_pending()
    if not p.get("uid"):
        return {"ok": True, "state": "idle"}
    det = detect_variant(variant or p.get("variant"))
    data = read_storage(det["storage"])
    keys = login_keys(data)
    if STORAGE_KEY not in keys:
        return {"ok": True, "state": "pending", "target": p.get("label")}
    try:
        auth = decrypt_auth(keys[STORAGE_KEY])
    except Exception:  # noqa: BLE001
        return {"ok": True, "state": "pending", "target": p.get("label")}
    live_uid = str(auth.get("userId") or "")
    if live_uid != str(p.get("uid")):
        return {"ok": True, "state": "mismatch", "target": p.get("label"),
                "live_uid": _mask(live_uid, 6)}

    # 命中目标：确认 token 有效（能查积分），再采集回快照
    v = load_vault()
    acc = v["accounts"].get(p["id"])
    if not acc:
        _clear_pending()
        return {"ok": False, "state": "error", "error": "目标账号已从保险库移除"}
    chk = call_acc(v, acc, "credits")
    if not chk.get("ok") and _auth_err(chk):
        # token 还没稳定（客户端刚登录还在初始化），让用户稍等再轮询
        return {"ok": True, "state": "pending", "target": p.get("label"),
                "note": "已检测到登录，等待令牌就绪"}
    # 采集现场最新登录态（含客户端可能已轮换的 RT）
    cap = capture_current(det["id"], acc.get("label") or "")
    _clear_pending()
    return {"ok": True, "state": "done", "id": p["id"],
            "label": cap.get("label") or p.get("label"),
            "credits": chk if chk.get("ok") else None}


def cmd_list() -> dict:
    vault = load_vault()
    # 以活信封为准：用户在客户端手动登录/换号时，保险库的 current 会过期。
    # 顺带把当前登录号新鲜的登录键同步回快照（客户端维护的 RT 链是最新的）。
    live_uid = ""
    keys = _live_keys(None)
    if keys:
        try:
            live_uid = str(decrypt_auth(keys[STORAGE_KEY]).get("userId") or "")
        except Exception:  # noqa: BLE001
            live_uid = ""
    live_aid = _acc_id(live_uid) if live_uid else ""
    if live_aid and live_aid in vault["accounts"]:
        a = vault["accounts"][live_aid]
        changed = False
        if a.get("keys") != keys:
            a["keys"] = keys
            a["captured_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            changed = True
        try:
            re_exp = str(decrypt_auth(keys[STORAGE_KEY]).get("refreshExpiredAt") or "")
            if re_exp and re_exp != a.get("refresh_expired_at"):
                a["refresh_expired_at"] = re_exp
                changed = True
        except Exception:  # noqa: BLE001
            pass
        if vault.get("current") != live_aid:
            vault["current"] = live_aid
            changed = True
        if changed:
            save_vault(vault)
    items = []
    for aid, a in vault["accounts"].items():
        items.append({"id": aid, "label": a["label"], "variant": a["variant"],
                      "uid": _mask(a["uid"], 6), "email": _mask(a.get("email"), 3),
                      "region": a.get("region"), "captured_at": a.get("captured_at"),
                      "refresh_expired_at": a.get("refresh_expired_at"),
                      "current": aid == live_aid or (not live_aid and aid == vault.get("current"))})
    return {"ok": True, "accounts": items, "count": len(items)}


def main() -> None:
    argv = sys.argv[1:]
    args, opts = [], {}
    VALUE_OPTS = {"label", "variant"}
    pending = None
    for a in argv:
        if pending:
            opts[pending] = a
            pending = None
        elif a.startswith("--"):
            k, _, v = a[2:].partition("=")
            if k in VALUE_OPTS and not v and a == "--" + k:
                pending = k
            else:
                opts[k] = v if v else True
        else:
            args.append(a)
    to_json = "--json" in opts
    if not args:
        print(__doc__)
        return
    cmd, rest = args[0], args[1:]
    try:
        if cmd == "status":
            r = cmd_status(opts.get("variant"))
        elif cmd == "capture":
            r = capture_current(opts.get("variant"), opts.get("label") or "")
        elif cmd == "list":
            r = cmd_list()
        elif cmd == "rename" and len(rest) >= 2:
            vault, _ = resolve_account(rest[0])
            vault["accounts"][rest[0]]["label"] = rest[1]
            save_vault(vault)
            r = {"ok": True}
        elif cmd == "remove" and rest:
            vault, _ = resolve_account(rest[0])
            del vault["accounts"][rest[0]]
            if vault.get("current") == rest[0]:
                vault["current"] = None
            save_vault(vault)
            r = {"ok": True}
        elif cmd == "switch" and rest:
            sync_ids = None
            if opts.get("sync-ids"):
                sync_ids = [x for x in str(opts["sync-ids"]).split(",") if x]
            r = do_switch(rest[0], close_running=bool(opts.get("close-running")),
                          relaunch=bool(opts.get("relaunch")),
                          dry_run=bool(opts.get("dry-run")),
                          sync_tasks=bool(opts.get("sync-tasks")),
                          sync_ids=sync_ids,
                          sync_overwrite=bool(opts.get("sync-overwrite")))
        elif cmd == "open":
            det = detect_variant(opts.get("variant"))
            if det["exe"]:
                _launch_exe(det["exe"])
                r = {"ok": True, "launched": str(det["exe"])}
            else:
                r = {"ok": False, "error": "未找到 TRAE 可执行文件，请手动启动"}
        elif cmd == "relogin" and rest:
            r = do_relogin(rest[0])
        elif cmd == "relogin-check":
            r = cmd_relogin_check(opts.get("variant"))
        elif cmd == "credits":
            vault, acc = resolve_account(rest[0] if rest else "current")
            r = call_acc(vault, acc, "credits")
        elif cmd == "checkin":
            vault, acc = resolve_account(rest[0] if rest else "current")
            r = call_acc(vault, acc, "checkin",
                         claim=(rest[1] if len(rest) > 1 else "status") == "claim")
        else:
            r = {"ok": False, "error": "未知命令：%s" % cmd}
    except SystemExit as e:
        r = {"ok": False, "error": "退出"}
        msg = str(e.code)
        try:
            r = json.loads(msg)
        except Exception:
            if msg:
                r = {"ok": False, "error": msg}
    except Exception as e:  # noqa: BLE001
        r = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
