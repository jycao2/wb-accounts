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
  * 不实现 OAuth/刷新令牌；refreshExpiredAt 过期需回官方客户端重新登录再 capture。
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
    pt = aes128_cbc_decrypt(fh[:16], fh[16:32], buf[38:])[64:]
    pad = pt[-1] if pt else 0
    if 1 <= pad <= 16:
        return pt[:-pad]
    return pt.rstrip(b"\x00").rstrip()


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
    elif code in (1001, 1002):
        out.update(ok=False, message="登录态失效：回 TRAE 重新登录后重新 capture")
    return out


# ---------------------------------------------------------------------------
# 切换
# ---------------------------------------------------------------------------


def do_switch(ref: str, close_running: bool = False, relaunch: bool = False,
              dry_run: bool = False) -> dict:
    vault, acc = resolve_account(ref)
    det = detect_variant(acc.get("variant"))
    spec = VARIANTS[det["id"]]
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
    launched = False
    if relaunch and det["exe"]:
        subprocess.Popen([str(det["exe"])], cwd=str(det["exe"].parent),
                         creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        launched = True
    return {"ok": True, "switched_to": acc["id"], "label": acc["label"],
            "rolled_back": False, "relaunched": launched,
            "note": "备份已存 %s（加密）" % BACKUP_FILE.name}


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


def cmd_list() -> dict:
    vault = load_vault()
    items = []
    for aid, a in vault["accounts"].items():
        items.append({"id": aid, "label": a["label"], "variant": a["variant"],
                      "uid": _mask(a["uid"], 6), "email": _mask(a.get("email"), 3),
                      "region": a.get("region"), "captured_at": a.get("captured_at"),
                      "refresh_expired_at": a.get("refresh_expired_at"),
                      "current": aid == vault.get("current")})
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
            r = do_switch(rest[0], close_running=bool(opts.get("close-running")),
                          relaunch=bool(opts.get("relaunch")),
                          dry_run=bool(opts.get("dry-run")))
        elif cmd == "open":
            det = detect_variant(opts.get("variant"))
            if det["exe"]:
                subprocess.Popen([str(det["exe"])], cwd=str(det["exe"].parent),
                                 creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
                r = {"ok": True, "launched": str(det["exe"])}
            else:
                r = {"ok": False, "error": "未找到 TRAE 可执行文件，请手动启动"}
        elif cmd == "credits":
            _, acc = resolve_account(rest[0] if rest else "current")
            r = api_credits(token_of(acc))
        elif cmd == "checkin":
            _, acc = resolve_account(rest[0] if rest else "current")
            r = api_checkin(token_of(acc), claim=(rest[1] if len(rest) > 1 else "status") == "claim")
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
