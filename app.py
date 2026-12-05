import json
import logging
import os
import re
from urllib.parse import parse_qs, quote, urljoin, urlparse

import requests
from flask import Flask, Response, jsonify, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
log = logging.getLogger("tera")

COOKIE = os.getenv("COOKIE_JSON", "")
DOMAINS = [d.strip() for d in os.getenv(
    "TERABOX_DOMAINS", "www.terabox.com,www.1024terabox.com,www.teraboxapp.com").split(",") if d.strip()]
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
APP_ID = "250528"
BASE_PARAMS = {"app_id": APP_ID, "web": "1", "channel": "dubox", "clienttype": "0"}

TOKEN_PATTERNS = [
    r"fn%28%22([0-9A-Za-z]+)%22%29",
    r'fn\(%22([0-9A-Za-z]+)%22\)',
    r'fn\("([0-9A-Za-z]+)"\)',
    r'jsToken["\']?\s*[:=]\s*["\']([0-9A-Za-z]+)["\']',
]


def parse_cookie(raw: str) -> dict:
    raw = (raw or "").strip().strip('"').strip("'")
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            return {k: str(v) for k, v in json.loads(raw).items()}
        except ValueError:
            pass
    if ";" in raw or raw.startswith("ndus="):
        return dict(p.strip().split("=", 1) for p in raw.split(";") if "=" in p)
    return {"ndus": raw}


def parse_surl(url: str):
    p = urlparse(url)
    q = parse_qs(p.query)
    if "surl" in q:
        return q["surl"][0]
    m = re.search(r"/s/([\w-]+)", p.path)
    if m:
        val = m.group(1)
        return val[1:] if val.startswith("1") else val
    return None


def new_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
    s.cookies.update(parse_cookie(COOKIE))
    return s


def get_js_token(s, domain, surl):
    r = s.get(f"https://{domain}/wap/share/filelist", params={"surl": surl}, timeout=20)
    log.info("page %s -> %s (%d bytes)", domain, r.status_code, len(r.text))
    for pat in TOKEN_PATTERNS:
        m = re.search(pat, r.text)
        if m:
            return m.group(1)
    return None


def verify_password(s, domain, surl, token, pwd):
    r = s.post(
        f"https://{domain}/share/verify",
        params={**BASE_PARAMS, "surl": surl, "jsToken": token},
        data={"pwd": pwd, "vcode": "", "vcode_str": ""},
        timeout=20,
    )
    j = r.json()
    if j.get("errno") != 0:
        raise ValueError(f"Password salah atau ditolak (errno {j.get('errno')})")
    s.cookies.set("BDCLND", j["randsk"], domain=f".{domain.split('.', 1)[-1]}")
    return j["randsk"]


def list_files(s, domain, surl, token, folder=None):
    params = {
        **BASE_PARAMS, "jsToken": token, "shorturl": surl,
        "page": "1", "num": "100", "by": "name", "order": "asc", "site_referer": "",
    }
    if folder:
        params.update({"dir": folder, "root": "0"})
    else:
        params["root"] = "1"
    r = s.get(f"https://{domain}/share/list", params=params, timeout=30)
    return r.json()


@app.get("/health")
def health():
    return jsonify(status="ok", cookie_loaded=bool(parse_cookie(COOKIE)))


@app.get("/api")
def api():
    surl = request.args.get("surl") or (parse_surl(request.args["url"]) if request.args.get("url") else None)
    if not surl:
        return jsonify(status="error", message="Isi parameter url atau surl"), 400

    pwd = request.args.get("pwd")
    folder = request.args.get("dir")
    manual_token = request.args.get("jsToken")
    last_err = "Tidak ada domain yang berhasil"

    for domain in DOMAINS:
        try:
            s = new_session()
            token = manual_token or get_js_token(s, domain, surl)
            if not token:
                last_err = (f"Gagal ambil jsToken dari {domain} "
                            "(kemungkinan halaman verifikasi/captcha). "
                            "Coba kirim jsToken manual lewat parameter jsToken.")
                continue
            if pwd:
                verify_password(s, domain, surl, token, pwd)
            data = list_files(s, domain, surl, token, folder)
            if data.get("errno") != 0:
                last_err = f"TeraBox errno {data.get('errno')} di {domain}"
                if data.get("errno") in (-9, 400141):
                    return jsonify(status="error", requires_password=True,
                                   message="Link butuh password, tambahkan &pwd=..."), 403
                continue
            files = [{
                "filename": f.get("server_filename"),
                "size": int(f.get("size", 0) or 0),
                "is_dir": f.get("isdir") in (1, "1"),
                "path": f.get("path"),
                "fs_id": str(f.get("fs_id")),
                "category": f.get("category"),
                "thumbnail": (f.get("thumbs") or {}).get("url3"),
                "download_link": f.get("dlink"),
            } for f in data.get("list", [])]
            return jsonify(status="success", domain=domain, count=len(files), files=files)
        except ValueError as e:
            return jsonify(status="error", message=str(e)), 403
        except Exception as e:  # noqa: BLE001
            log.exception("domain %s gagal", domain)
            last_err = f"{domain}: {e}"

    return jsonify(status="error", message=last_err), 502



def open_share(surl, pwd=None, manual_token=None):
    last = "Tidak ada domain yang berhasil"
    for domain in DOMAINS:
        try:
            s = new_session()
            token = manual_token or get_js_token(s, domain, surl)
            if not token:
                last = f"Gagal ambil jsToken dari {domain} (kemungkinan halaman verifikasi)."
                continue
            if pwd:
                verify_password(s, domain, surl, token, pwd)
            return s, domain, token
        except ValueError:
            raise
        except Exception as e:  # noqa: BLE001
            last = f"{domain}: {e}"
    raise RuntimeError(last)


def get_share_info(s, domain, surl, token):
    r = s.get(
        f"https://{domain}/api/shorturlinfo",
        params={**BASE_PARAMS, "jsToken": token, "shorturl": "1" + surl, "root": "1"},
        timeout=20,
    )
    return r.json()


def get_dlink(s, domain, token, info, fid):
    params = {
        **BASE_PARAMS, "jsToken": token,
        "shareid": info["shareid"], "uk": info["uk"],
        "sign": info["sign"], "timestamp": info["timestamp"],
        "primaryid": info["shareid"], "product": "share", "nozip": "0",
        "fid_list": json.dumps([int(fid)]),
    }
    r = s.get(f"https://{domain}/share/download", params=params, timeout=30)
    j = r.json()
    dlink = j.get("dlink")
    if not dlink and j.get("list"):
        dlink = j["list"][0].get("dlink")
    return dlink, j


@app.get("/dl")
def dl():
    surl = request.args.get("surl") or (parse_surl(request.args["url"]) if request.args.get("url") else None)
    fid = request.args.get("fid")
    if not surl or not fid:
        return jsonify(status="error", message="Isi url (atau surl) dan fid"), 400
    try:
        s, domain, token = open_share(surl, request.args.get("pwd"), request.args.get("jsToken"))
        info = get_share_info(s, domain, surl, token)
        if info.get("errno") != 0:
            return jsonify(status="error", step="shorturlinfo", errno=info.get("errno")), 502
        dlink, raw = get_dlink(s, domain, token, info, fid)
    except ValueError as e:
        return jsonify(status="error", message=str(e)), 403
    except Exception as e:  # noqa: BLE001
        log.exception("dl gagal")
        return jsonify(status="error", message=str(e)), 502

    if not dlink:
        return jsonify(status="error", step="share/download", errno=raw.get("errno"),
                       message="TeraBox tidak memberi link download untuk file ini"), 502
    if request.args.get("mode") == "link":
        return jsonify(status="success", download_link=dlink)

    headers = {"User-Agent": UA}
    if request.headers.get("Range"):
        headers["Range"] = request.headers["Range"]
    up = s.get(dlink, headers=headers, stream=True, timeout=30, allow_redirects=True)
    keep = ("content-type", "content-length", "content-range", "accept-ranges", "content-disposition")
    out_headers = {k: v for k, v in up.headers.items() if k.lower() in keep}
    return Response(up.iter_content(65536), status=up.status_code, headers=out_headers)



@app.get("/")
def index():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
    with open(path, encoding="utf-8") as fh:
        return Response(fh.read(), mimetype="text/html")


ALLOWED_SUFFIXES = [x.strip() for x in os.getenv(
    "ALLOWED_HOST_SUFFIXES",
    "terabox.com,1024terabox.com,1024tera.com,teraboxcdn.com,terabox.app,teraboxapp.com,freeterabox.com,baidupcs.com",
).split(",") if x.strip()]


def host_allowed(url):
    p = urlparse(url)
    h = (p.hostname or "").lower()
    return p.scheme in ("http", "https") and any(h == x or h.endswith("." + x) for x in ALLOWED_SUFFIXES)


def seg_url(base, ref):
    return "/seg?u=" + quote(urljoin(base, ref), safe="")


def rewrite_m3u8(text, base):
    out = []
    for line in text.splitlines():
        t = line.strip()
        if not t:
            out.append(line)
        elif t.startswith("#"):
            out.append(re.sub(r'URI="([^"]+)"', lambda m: 'URI="' + seg_url(base, m.group(1)) + '"', line))
        else:
            out.append(seg_url(base, t))
    return "\n".join(out) + "\n"


STREAM_VARIANTS = [
    {"type": "M3U8_AUTO_480", "esl": "1", "ehps": "1"},
    {"type": "M3U8_AUTO_480", "esl": "0", "ehps": "0"},
    {"type": "M3U8_AUTO_480"},
]
MAX_ROUNDS = int(os.getenv("STREAM_ROUNDS", "6"))
SEG_RANGE = re.compile(r"range(?:=|%3[Dd])([0-9]+)-([0-9]+)")
TS_SIZE = re.compile(r"ts_size(?:=|%3[Dd])([0-9]+)")
EXTINF = re.compile(r"#EXTINF:([0-9.]+)")


def fetch_one(s, domain, token, info, fid, v):
    """Satu permintaan playlist ke TeraBox dengan satu kombinasi parameter."""
    params = {**BASE_PARAMS, "jsToken": token, "uk": info["uk"], "shareid": info["shareid"],
              "sign": info["sign"], "timestamp": info["timestamp"], "fid": fid,
              "isplayer": "1", **v}
    try:
        r = s.get(f"https://{domain}/share/streaming", params=params, timeout=30)
    except requests.exceptions.RequestException:
        return None
    return r if r.text.lstrip().startswith("#EXTM3U") else None


def parse_entries(text, base):
    out, dur = [], None
    for line in text.splitlines():
        t = line.strip()
        if t.startswith("#EXTINF"):
            dur = t
        elif t and not t.startswith("#") and dur:
            out.append((dur, urljoin(base, t)))
            dur = None
    return out


PART = re.compile(r"_([0-9]+)_ts/")


def merge_parts(responses):
    """Gabungkan segment dari semua respons, dikelompokkan per bagian (_N_ts) lalu per range."""
    groups = {}
    for r in responses:
        for dur, url in parse_entries(r.text, r.url):
            m = SEG_RANGE.search(url)
            if m:
                groups.setdefault(url.split("?")[0], {}).setdefault(int(m.group(1)), (dur, url))
    parts = {}
    for base, segs in groups.items():
        pm = PART.search(base)
        idx = int(pm.group(1)) if pm else 1
        if idx not in parts or len(segs) > len(parts[idx]):
            parts[idx] = segs
    return {i: [parts[i][k] for k in sorted(parts[i])] for i in sorted(parts)}


def is_complete(entries):
    """Lengkap kalau range menyambung dari byte 0 sampai ts_size."""
    if not entries:
        return False
    rg = [tuple(int(x) for x in SEG_RANGE.search(u).groups()) for _, u in entries]
    m = TS_SIZE.search(entries[0][1])
    if not m or rg[0][0] != 0:
        return False
    if any(y[0] != x[1] + 1 for x, y in zip(rg, rg[1:])):
        return False
    return rg[-1][1] + 1 >= int(m.group(1))


def sub_param(url, name, value):
    return re.sub("([?&])" + name + "=[^&]*", lambda m: m.group(1) + name + "=" + str(value), url, count=1)


def fill_gaps(entries):
    """Isi bagian yang belum terkumpul dengan satu segment besar per celah (range disambung)."""
    if not entries:
        return entries, []
    rg = [tuple(int(x) for x in SEG_RANGE.search(u).groups()) for _, u in entries]
    nbytes = sum(b - a + 1 for a, b in rg)
    secs = sum(float(EXTINF.search(d).group(1)) for d, _ in entries if EXTINF.search(d))
    rate = secs / nbytes if nbytes and secs else 0.00002
    m = TS_SIZE.search(entries[0][1])
    total = int(m.group(1)) if m else None
    tmpl = entries[0][1]
    out, synth, pos = [], [], 0

    def make(a, b):
        dur = max(1, round((b - a + 1) * rate))
        url = sub_param(sub_param(sub_param(tmpl, "range", f"{a}-{b}"), "len", b - a + 1), "dtime", dur)
        e = (f"#EXTINF:{dur},", url)
        synth.append(e)
        return e

    for (a, b), e in zip(rg, entries):
        if a > pos:
            out.append(make(pos, a - 1))
        out.append(e)
        pos = b + 1
    if total and pos < total:
        out.append(make(pos, total - 1))
    return out, synth


def probe(url):
    """Cek satu segment: status, ukuran, dan apakah byte pertama adalah sync byte TS (0x47)."""
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Referer": "https://www.terabox.com/"},
                         stream=True, timeout=(10, 20))
        head = next(r.iter_content(188), b"")
        r.close()
        return {"status": r.status_code, "length": r.headers.get("Content-Length"), "ts_sync": head[:1] == b"G"}
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}


MAX_ROUNDS = int(os.getenv("STREAM_ROUNDS", "8"))
WORKERS = int(os.getenv("STREAM_WORKERS", "4"))
BUDGET = float(os.getenv("STREAM_BUDGET", "25"))


def total(parts):
    return sum(len(p) for p in parts.values())


def all_complete(parts):
    return bool(parts) and sorted(parts) == list(range(1, max(parts) + 1)) and all(is_complete(p) for p in parts.values())


def collect_segments(s, domain, token, info, fid, want_type=None):
    """Minta playlist berulang kali (paralel) sampai tidak ada segment baru atau waktu habis."""
    import time as _t
    from concurrent.futures import ThreadPoolExecutor
    variants = [v for v in STREAM_VARIANTS if not want_type or v["type"] == want_type]
    t0, got, rounds, parts, stale = _t.time(), [], [], {}, 0
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for i in range(MAX_ROUNDS):
            vs = [variants[(i * WORKERS + k) % len(variants)] for k in range(WORKERS)]
            batch = [r for r in ex.map(lambda v: fetch_one(s, domain, token, info, fid, v), vs) if r is not None]
            got += batch
            before = total(parts)
            parts = merge_parts(got)
            rounds.append({"round": i + 1, "ok": len(batch), "known": total(parts), "parts": len(parts)})
            stale = stale + 1 if total(parts) == before else 0
            if (all_complete(parts) and stale >= 2) or stale >= 3 or _t.time() - t0 > BUDGET:
                break
    return got, parts, rounds


def build_m3u8(parts):
    allv = [e for p in parts for e in p]
    durs = [float(EXTINF.search(d).group(1)) for d, _ in allv if EXTINF.search(d)]
    out = ["#EXTM3U", f"#EXT-X-TARGETDURATION:{max([15] + [int(x) + 1 for x in durs])}"]
    for p in parts:
        out.append("#EXT-X-DISCONTINUITY")
        for dur, url in p:
            out += [dur, seg_url(url, url)]
    out.append("#EXT-X-ENDLIST")
    return "\n".join(out) + "\n"


@app.get("/stream")
def stream():
    surl = request.args.get("surl") or (parse_surl(request.args["url"]) if request.args.get("url") else None)
    fid = request.args.get("fid")
    if not surl or not fid:
        return jsonify(status="error", message="Isi url (atau surl) dan fid"), 400
    try:
        s, domain, token = open_share(surl, request.args.get("pwd"), request.args.get("jsToken"))
        info = get_share_info(s, domain, surl, token)
        if info.get("errno") != 0:
            return jsonify(status="error", step="shorturlinfo", errno=info.get("errno")), 502
        got, parts, rounds = collect_segments(s, domain, token, info, fid, request.args.get("type"))
    except ValueError as e:
        return jsonify(status="error", message=str(e)), 403
    except Exception as e:  # noqa: BLE001
        log.exception("stream gagal")
        return jsonify(status="error", step="stream", message=str(e)), 502

    do_fill = request.args.get("fill", "1") != "0"
    full, synth, report = [], [], {}
    for idx, ents in parts.items():
        f, sy = fill_gaps(ents) if do_fill else (ents, [])
        full.append(f)
        synth += sy
        report[idx] = {"known": len(ents), "complete": is_complete(ents), "synthetic": len(sy)}
    missing = [i for i in range(1, max(parts) + 1) if i not in parts] if parts else []
    log.info("stream: bagian=%d asli=%d sintetis=%d hilang=%s rounds=%d",
             len(parts), total(parts), len(synth), missing, len(rounds))
    if request.args.get("debug"):
        return jsonify(cookie_loaded=bool(parse_cookie(COOKIE)), parts=report, missing_parts=missing,
                       rounds=rounds, probe_synthetic=[{"range": SEG_RANGE.search(u).group(0), "probe": probe(u)}
                                                       for _, u in synth[:3]])
    if full:
        return Response(build_m3u8(full), mimetype="application/vnd.apple.mpegurl",
                        headers={"X-Parts": str(len(parts)), "X-Missing-Parts": ",".join(map(str, missing))})
    if got:
        return Response(rewrite_m3u8(got[0].text, got[0].url), mimetype="application/vnd.apple.mpegurl")
    return jsonify(status="error", step="share/streaming",
                   message="TeraBox tidak memberi stream untuk file ini"), 502


@app.get("/seg")
def seg():
    u0 = request.args.get("u", "")
    headers = {"User-Agent": UA, "Referer": "https://www.terabox.com/"}
    if request.headers.get("Range"):
        headers["Range"] = request.headers["Range"]
    up = None
    for attempt in range(3):
        u, up = u0, None
        try:
            for _ in range(4):
                if not host_allowed(u):
                    return jsonify(status="error", message="Host tidak diizinkan"), 403
                up = requests.get(u, headers=headers, stream=True, timeout=(6, 20), allow_redirects=False)
                if up.status_code in (301, 302, 303, 307, 308) and up.headers.get("Location"):
                    u = urljoin(u, up.headers["Location"])
                    continue
                break
            if up.status_code < 500:
                break
            log.info("seg percobaan %d: HTTP %d", attempt + 1, up.status_code)
            up.close()
            up = None
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            log.info("seg percobaan %d gagal: %s", attempt + 1, type(e).__name__)
            up = None
    if up is None:
        return jsonify(status="error", message="Upstream lambat atau gagal"), 504
    ctype = up.headers.get("Content-Type", "").lower()
    if "mpegurl" in ctype or u.split("?")[0].endswith(".m3u8"):
        return Response(rewrite_m3u8(up.text, u), mimetype="application/vnd.apple.mpegurl")
    keep = ("content-type", "content-length", "content-range", "accept-ranges")
    return Response(up.iter_content(65536), status=up.status_code,
                    headers={k: v for k, v in up.headers.items() if k.lower() in keep})


@app.get("/docs")
def docs():
    from flask import send_from_directory
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "api-docs.html")


@app.errorhandler(requests.exceptions.RequestException)
def upstream_err(e):
    log.info("upstream error: %s", type(e).__name__)
    return jsonify(status="error", message="Upstream lambat atau gagal"), 504

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
