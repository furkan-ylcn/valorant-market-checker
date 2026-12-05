"""Riot kimlik doğrulama (ssid çereziyle yeniden giriş) ve Valorant dükkanı.

Akış:
  1. ssid çereziyle auth.riotgames.com/authorize çağrılır, yönlendirme
     adresinden access_token ve id_token alınır (şifre gerekmez).
  2. Entitlement jetonu, PUUID ve bölge (shard) alınır.
  3. pd.{shard}.a.pvp.net üzerinden dükkan ve cüzdan çekilir.
  4. Kimlikler valorant-api.com ile isim/görsele çevrilir.
"""

import base64
import http.client
import json
import ssl
import time
import urllib.parse
import urllib.request

import secure_store

AUTH_HOST = "auth.riotgames.com"
AUTH_PATH = "/authorize?" + urllib.parse.urlencode({
    "redirect_uri": "https://playvalorant.com/opt_in",
    "client_id": "play-valorant-web-prod",
    "response_type": "token id_token",
    "nonce": "1",
    "scope": "account openid",
})
LOGIN_URL = f"https://{AUTH_HOST}{AUTH_PATH}"

USER_AGENTS = [
    "RiotClient/99.0.0.0000000.0000000 rso-auth (Windows;10;;Professional, x64)",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36",
]

CLIENT_PLATFORM = base64.b64encode(json.dumps({
    "platformType": "PC",
    "platformOS": "Windows",
    "platformOSVersion": "10.0.19042.1.256.64bit",
    "platformChipset": "Unknown",
}).encode()).decode()

CURRENCY = {
    "85ad13f7-3d1b-5128-9eb2-7cd8ee0b5741": "VP",
    "e59aa87c-4cbf-517a-5983-6e81511be9b7": "Radianite",
    "85ca954a-41f2-ce94-9b45-8ca3dd39a00d": "Kingdom Credits",
}
VP = "85ad13f7-3d1b-5128-9eb2-7cd8ee0b5741"
LANG = "tr-TR"


class AuthError(Exception):
    """ssid geçersiz ya da süresi dolmuş: kullanıcının yeniden giriş yapması gerekir."""


class RiotError(Exception):
    pass


def parse_cookies(text: str) -> dict:
    """Yapıştırılan metni çerez sözlüğüne çevirir.

    Kabul edilenler: tüm Cookie satırı ('ssid=...; tdid=...; clid=...'),
    başında 'cookie:' olan hali ya da yalnızca ssid değeri.
    """
    text = text.strip().strip('"').strip()
    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    if "ssid=" not in text and ";" not in text:
        return {"ssid": text}  # yalnızca değer yapıştırılmış
    cookies = {}
    for part in text.replace("\n", ";").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k and v:
            cookies[k.strip()] = v.strip()
    return cookies


def extract_ssid(text: str) -> str:
    return parse_cookies(text).get("ssid", "")


def _base_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):
        # Bazı Python kurulumları (ör. msys2) Windows sertifika deposunu okumaz.
        try:
            import certifi
            ctx.load_verify_locations(certifi.where())
        except ImportError:
            pass
    return ctx


_SSL = _base_ssl_context()


def _auth_ssl_context() -> ssl.SSLContext:
    ctx = _base_ssl_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(":".join([
        "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    ]))
    return ctx


def _json_request(url, method="GET", headers=None, body=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", USER_AGENTS[0])
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode(errors="replace")
        if e.code in (400, 401, 403) and "pvp.net" in url:
            raise AuthError(f"Riot oturumu reddetti ({e.code}).") from e
        raise RiotError(f"{url.split('?')[0]} -> HTTP {e.code}: {detail}") from e
    except urllib.error.URLError as e:
        raise RiotError(f"Bağlantı hatası: {e.reason}") from e


def _reauth(cookies: dict):
    """Kayıtlı çerezlerle access_token alır. (tokens, güncel_çerezler) döner."""
    if isinstance(cookies, str):
        cookies = {"ssid": cookies}
    last_status = None
    reason = ""
    # Çerezler tarayıcıdan geldiği için önce tarayıcı User-Agent'ı ile dene.
    for ua in reversed(USER_AGENTS):
        conn = http.client.HTTPSConnection(AUTH_HOST, timeout=15, context=_auth_ssl_context())
        try:
            conn.request("GET", AUTH_PATH, headers={
                "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items()),
                "User-Agent": ua,
                "Accept": "text/html,application/xhtml+xml,application/json",
                "Accept-Language": "tr-TR,tr;q=0.9,en;q=0.8",
            })
            resp = conn.getresponse()
            resp.read()
            last_status = resp.status
            location = resp.getheader("Location") or ""
            updated = dict(cookies)
            for sc in resp.msg.get_all("Set-Cookie") or []:
                k, _, v = sc.split(";", 1)[0].partition("=")
                if k == "__cf_bm":
                    continue
                if v:
                    updated[k] = v
        finally:
            conn.close()

        loc = urllib.parse.urlparse(location)
        # Tanılama: jetonları değil, yalnızca nereye yönlendirildiğini yaz.
        print(f"[auth] UA={'browser' if 'Mozilla' in ua else 'riotclient'} HTTP {resp.status} -> "
              f"{loc.netloc}{loc.path} çerezler={sorted(cookies)}", flush=True)

        if resp.status == 403:
            reason = "Riot/Cloudflare isteği engelledi (HTTP 403)."
            continue
        if "access_token=" in location:
            frag = urllib.parse.parse_qs(loc.fragment)
            return {
                "access_token": frag["access_token"][0],
                "id_token": frag["id_token"][0],
                "expires_at": time.time() + int(frag.get("expires_in", ["3600"])[0]) - 120,
            }, updated
        err = urllib.parse.parse_qs(loc.query).get("error") or urllib.parse.parse_qs(loc.fragment).get("error")
        if err:
            reason = f"Riot hata döndürdü: {err[0]}."
        elif "authenticate.riotgames.com" in loc.netloc or "/login" in loc.path:
            reason = "Riot çerezleri kabul etmedi ve giriş sayfasına yönlendirdi."
        else:
            reason = f"Beklenmeyen yanıt (HTTP {resp.status})."
        if resp.status != 403:
            break

    if last_status == 403:
        raise RiotError(reason)
    hint = ("" if len(cookies) > 1 else
            " Yalnızca ssid yetmiyor: tarayıcıdaki Cookie satırının tamamını yapıştır.")
    raise AuthError(f"{reason}{hint}")


class RiotSession:
    def __init__(self):
        self._s = None  # önbellekteki oturum bilgisi (bellekte, diske yazılmaz)

    def clear(self):
        self._s = None

    def _session(self):
        if self._s and self._s["expires_at"] > time.time():
            return self._s
        cookies = secure_store.load_cookies()
        if not cookies or not cookies.get("ssid"):
            raise AuthError("Kayıtlı oturum yok.")
        tokens, updated = _reauth(cookies)
        if updated != cookies:
            secure_store.save_cookies(updated)  # Riot çerezleri yenilediyse sakla

        bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
        ent = _json_request("https://entitlements.auth.riotgames.com/api/token/v1",
                            "POST", bearer, {})["entitlements_token"]
        info = _json_request("https://auth.riotgames.com/userinfo", headers=bearer)
        geo = _json_request("https://riot-geo.pas.si.riotgames.com/pas/v1/product/valorant",
                            "PUT", bearer, {"id_token": tokens["id_token"]})
        region = geo["affinities"]["live"]
        shard = {"latam": "na", "br": "na"}.get(region, region)
        version = _json_request("https://valorant-api.com/v1/version")["data"]["riotClientVersion"]

        acct = info.get("acct") or {}
        name = f"{acct.get('game_name', '')}#{acct.get('tag_line', '')}".strip("#")
        self._s = {
            "expires_at": tokens["expires_at"],
            "puuid": info["sub"],
            "name": name,
            "region": region,
            "shard": shard,
            "headers": {
                **bearer,
                "X-Riot-Entitlements-JWT": ent,
                "X-Riot-ClientVersion": version,
                "X-Riot-ClientPlatform": CLIENT_PLATFORM,
            },
        }
        return self._s

    def verify(self):
        self.clear()
        s = self._session()
        return {"name": s["name"], "region": s["region"]}

    def store(self):
        s = self._session()
        base = f"https://pd.{s['shard']}.a.pvp.net"
        front = _json_request(f"{base}/store/v3/storefront/{s['puuid']}", "POST", s["headers"], {})
        try:
            wallet = _json_request(f"{base}/store/v1/wallet/{s['puuid']}", headers=s["headers"])
            balances = {CURRENCY.get(k, k): v for k, v in wallet.get("Balances", {}).items()
                        if k in CURRENCY}
        except RiotError:
            balances = {}

        cat = catalog()
        panel = front.get("SkinsPanelLayout") or {}
        daily = []
        for offer in panel.get("SingleItemStoreOffers") or []:
            item_id = (offer.get("Rewards") or [{}])[0].get("ItemID") or offer.get("OfferID")
            daily.append({**cat.skin(item_id), "price": (offer.get("Cost") or {}).get(VP)})

        night = None
        bonus = front.get("BonusStore")
        if bonus and bonus.get("BonusStoreOffers"):
            night = {"remaining": bonus.get("BonusStoreRemainingDurationInSeconds"), "items": []}
            for b in bonus["BonusStoreOffers"]:
                o = b.get("Offer") or {}
                item_id = (o.get("Rewards") or [{}])[0].get("ItemID") or o.get("OfferID")
                night["items"].append({
                    **cat.skin(item_id),
                    "price": (o.get("Cost") or {}).get(VP),
                    "discounted": (b.get("DiscountCosts") or {}).get(VP),
                    "discount": b.get("DiscountPercent"),
                })

        bundles = []
        for bd in (front.get("FeaturedBundle") or {}).get("Bundles") or []:
            info = cat.bundle(bd.get("DataAssetID"))
            bundles.append({
                **info,
                "price": bd.get("TotalDiscountedCost", {}).get(VP)
                or sum((i.get("DiscountedPrice") or 0) for i in bd.get("Items") or []),
                "remaining": bd.get("DurationRemainingInSeconds"),
            })

        return {
            "account": {"name": s["name"], "region": s["region"]},
            "balances": balances,
            "daily": {"remaining": panel.get("SingleItemOffersRemainingDurationInSeconds"),
                      "items": daily},
            "night": night,
            "bundles": bundles,
            "fetched_at": int(time.time()),
        }


class _Catalog:
    def __init__(self):
        tiers = {t["uuid"]: t for t in _json_request(
            f"https://valorant-api.com/v1/contenttiers?language={LANG}")["data"]}
        self.levels = {}
        for skin in _json_request(
                f"https://valorant-api.com/v1/weapons/skins?language={LANG}", timeout=40)["data"]:
            tier = tiers.get(skin.get("contentTierUuid")) or {}
            color = (tier.get("highlightColor") or "")[:6]
            for lvl in skin.get("levels") or []:
                self.levels[lvl["uuid"]] = {
                    "name": skin["displayName"],
                    "icon": lvl.get("displayIcon") or skin.get("displayIcon"),
                    "tier": tier.get("devName") or tier.get("displayName"),
                    "tierIcon": tier.get("displayIcon"),
                    "color": f"#{color}" if color else None,
                }
        self.bundles = {b["uuid"]: b for b in _json_request(
            f"https://valorant-api.com/v1/bundles?language={LANG}", timeout=40)["data"]}
        self.loaded_at = time.time()

    def skin(self, uuid):
        return {"id": uuid, **self.levels.get(uuid, {"name": "Bilinmeyen eşya", "icon": None})}

    def bundle(self, uuid):
        b = self.bundles.get(uuid) or {}
        return {"id": uuid, "name": b.get("displayName", "Paket"),
                "icon": b.get("displayIcon2") or b.get("displayIcon")}


_catalog = None


def catalog():
    global _catalog
    if _catalog is None or time.time() - _catalog.loaded_at > 6 * 3600:
        _catalog = _Catalog()
    return _catalog
