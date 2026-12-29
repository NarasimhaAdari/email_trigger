import datetime
import email
import imaplib
import itertools
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

# ============================================================
# CONFIGURATION & CONSTANTS
# ============================================================

UNSUB_TEXT = {
    "unsubscribe", "unsub", "opt out", "opt-out", "optout",
    "manage preferences", "manage your preferences",
    "manage subscriptions", "subscription preferences",
    "communication preferences", "notification preferences",
    "email preferences", "update preferences",
    "update your preferences", "preference center",
    "preference centre", "remove me", "remove from this list",
    "remove from list", "stop emails", "stop receiving",
    "stop receiving these emails", "no longer wish to receive",
    "don't want to receive", "do not want to receive",
    "unfollow", "leave this list", "turn off these emails",
    "click here to unsubscribe",
}

UNSUB_URL_KEYWORDS = {
    "unsubscribe", "optout", "opt-out", "opt_out",
    "remove", "unsub", "unfollow", "email-preferences",
    "manage-preferences", "manage_preferences",
    "mailing/unsubscribe", "lists/unsubscribe",
    "preference-center", "preferencecenter",
    "preference_center", "subscription-center",
    "subscriptioncenter", "communication-preferences",
    "email-settings",
}

COMMON_SPAM_FOLDERS = [
    "[Gmail]/Spam",
    "Spam",
]

URL_INCLUSION_KEYWORDS = [
    "service-federalfiling", "wisechoiceloans", "bestloansquick", "federalfilinginfo", "izbuys", "insurvo", "maison7",
    "moengage", "bogs", "powerrefinance", "labelaarna", "dharishahayurveda", "infoloanoptions", "lizbuys", "anveshan",
    "thefinanciallyfreeteacher", "sundariihandmade", "veterandebthelp", "usemailora.com", "govloanoptions", "redbus",
    "financiallyfreenurse", "thedebtfreefirstresponder", "debtfreefirstresponder", "spoonacular", "govratealerts",
    "thedebtfreeteacher", "veterandebtassistance", "bigbustours", "infoquickenloans", "mailora", "mail",
    "sendibm3", "getagovtloan", "expresshomes", "purpawse", "swtantra", "usemailora", "use", "quick", "famyo",
    "businesstodayplus", "felloauth", "zola", "iffcourbangardens", "principalnews", "9ugks.r.sp1-brevo",
    "federalfiling", "federal-filing", "thefederalfiling", "accountancybreakdowninfo", "useme",
    "barrettfinancial", "marketingnewsdesk", "charleskeith", "usnews", "executivebreakdownnews", "bonfino", "edition",
    "industryslice", "pymnts", "communications.pymnts", "economy", "firstcry", "quicklly",
    "labor-economy", "spending", "martech", "latimes", "marketscreener", "inshot", "outlookbusiness",
    "summit", "russell", "ferrari", "letstalk", "bummer", "indianexpress", "imbaglobal", "updates.quicklly",
    "financesolutions", "linkedin", "sendibm", "tokyopens", "yplayz", "ryze", "meet5", "loandepot", "rytbank",
    "houseofekam", "nature4nature", "legalpracticepulse", "indiatimes", "offers", "servicelive", "trackk",
    "outlookindia", "openai", "googleplay", "sendclean", "intoday", "allidhealth", "getmychoices",
    "instagram", "letter", "okhai", "alltimeoffers", "infodaily", "smebreakdown", "vperfumes", "mwgzwaycuddbhald",
    "dispatch", "sj-r", "slice", "menewsdigest", "marketingnewsbrief", "retailbreakdown", "dailyinfo", "samhelpcenter",
    "dappunk", "goodwins", "dictionary", "jisora", "theater", "redirect.usemailora.com", "sendgrid",
    "arushafoods", "primawellness", "boga", "uniondebtassistance", "cor2ed", "otrack", "elink.getdailyhomeinfo",
    "federalcontractcenter", "federalfilingsupport", "fedcontractingcenters", "u116455743",
]
URL_INCLUSION_KEYWORDS_LOWER = [k.lower() for k in URL_INCLUSION_KEYWORDS]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
}

PROXYSCRAPE_URL = (
    "https://api.proxyscrape.com/v4/free-proxy-list/get"
    "?request=display_proxies&protocol=http&proxy_format=protocolipport&format=text"
)


# ============================================================
# 1. PROXY MANAGEMENT (PARALLEL PRE-VERIFICATION)
# ============================================================

def fetch_free_proxies():
    """Fetches raw free HTTP proxies from ProxyScrape API."""
    try:
        resp = requests.get(PROXYSCRAPE_URL, timeout=8)
        if resp.status_code == 200:
            proxies = [line.strip() for line in resp.text.splitlines() if line.strip()]
            print(f"[Proxy] Fetched {len(proxies)} raw proxies.")
            return proxies
    except Exception as e:
        print(f"[Proxy] Failed to fetch free proxies: {e}")
    return []


def _test_proxy(proxy_url):
    """Tests whether a single proxy is alive and returns (proxy_dict, ip)."""
    proxies = {"http": proxy_url, "https": proxy_url}
    try:
        resp = requests.get("https://api.ipify.org?format=json", proxies=proxies, timeout=3)
        if resp.status_code == 200:
            ip = resp.json().get("ip")
            if ip:
                return proxies, ip
    except Exception:
        pass
    return None


def build_working_proxy_pool(raw_proxies, max_to_test=120, max_workers=25, target_working=30):
    """Tests proxies in parallel once at startup to build a verified pool."""
    if not raw_proxies:
        return []

    sample = raw_proxies[:max_to_test]
    working = []
    print(f"[Proxy] Testing up to {len(sample)} proxies in parallel...")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_test_proxy, p) for p in sample]
        for future in as_completed(futures):
            result = future.result()
            if result:
                working.append(result)
                if len(working) >= target_working:
                    break

    print(f"[Proxy] Ready with {len(working)} fast working proxies.")
    return working


def get_current_ip():
    """Returns the runner's direct public IP address."""
    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=4)
        if resp.status_code == 200:
            return resp.json().get("ip", "Unknown")
    except Exception:
        pass
    return "Unknown"


# ============================================================
# 2. EMAIL PARSING & SAFETY FILTERING
# ============================================================

def _looks_like_unsub(a_tag, href_lower):
    """Checks only the link element itself and its URL for unsubscribe signals."""
    text = a_tag.get_text(" ", strip=True).lower()
    if any(kw in text for kw in UNSUB_TEXT):
        return True

    for attr in ("aria-label", "title"):
        val = (a_tag.get(attr) or "").strip().lower()
        if val and any(kw in val for kw in UNSUB_TEXT):
            return True

    for img in a_tag.find_all("img"):
        alt = (img.get("alt") or "").strip().lower()
        if alt and any(kw in alt for kw in UNSUB_TEXT):
            return True

    if any(kw in href_lower for kw in UNSUB_URL_KEYWORDS):
        return True

    return False


def _looks_like_resource(url):
    """Skips static resources (CSS, JS, images, fonts, media)."""
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()

        if hostname in {"fonts.googleapis.com", "fonts.gstatic.com"}:
            return True

        resource_extensions = (
            ".css", ".js", ".jpg", ".jpeg", ".png", ".gif",
            ".webp", ".svg", ".ico", ".woff", ".woff2",
            ".ttf", ".otf", ".mp3", ".mp4",
        )
        return path.endswith(resource_extensions)
    except Exception:
        return True


def extract_and_filter_urls(message_body):
    """
    Returns ([url], True) for the single best safe link in an email:
    1. First safe link matching URL_INCLUSION_KEYWORDS
    2. Fallback: first safe non-unsubscribe HTTP/HTTPS link
    Returns ([], False) if no safe link exists.
    """
    soup = BeautifulSoup(message_body, "html.parser")
    safe_links = []

    # Primary: HTML <a> tags
    for a_tag in soup.find_all("a", href=True):
        url = a_tag.get("href", "").strip().rstrip("'\">.")
        if not url.lower().startswith(("http://", "https://")):
            continue

        href_lower = url.lower()
        if _looks_like_unsub(a_tag, href_lower):
            print(f"     BLOCKED unsubscribe/opt-out link: {url}")
            continue
        if _looks_like_resource(url):
            continue

        if any(kw in href_lower for kw in URL_INCLUSION_KEYWORDS_LOWER):
            print(f"     ✓ Selected keyword-matched safe link: {url}")
            return [url], True

        safe_links.append(url)

    if safe_links:
        print(f"     ✓ Selected first safe link: {safe_links[0]}")
        return [safe_links[0]], True

    # Fallback: plain-text URLs
    plain_text = soup.get_text(" ", strip=True)
    text_urls = re.findall(r"https?://[^\s<>\"']+", plain_text, re.IGNORECASE)
    safe_text_links = []

    for url in text_urls:
        url = url.rstrip(".,;:!?)]}\"'")
        if not url.lower().startswith(("http://", "https://")):
            continue

        href_lower = url.lower()
        if any(kw in href_lower for kw in UNSUB_URL_KEYWORDS):
            print(f"     BLOCKED unsubscribe/opt-out URL: {url}")
            continue
        if _looks_like_resource(url):
            continue

        if any(kw in href_lower for kw in URL_INCLUSION_KEYWORDS_LOWER):
            print(f"     ✓ Selected keyword-matched text URL: {url}")
            return [url], True

        safe_text_links.append(url)

    if safe_text_links:
        print(f"     ✓ Selected first safe text URL: {safe_text_links[0]}")
        return [safe_text_links[0]], True

    return [], False


def get_email_body(full_msg):
    """Safely decodes the HTML (preferred) or plain-text body using its charset."""
    html_body = ""
    text_body = ""

    for part in full_msg.walk():
        ctype = part.get_content_type()
        payload = part.get_payload(decode=True)
        if not payload:
            continue

        charset = part.get_content_charset() or "utf-8"
        decoded = payload.decode(charset, errors="replace")

        if ctype == "text/html" and not html_body:
            html_body = decoded
        elif ctype == "text/plain" and not text_body:
            text_body = decoded

    return html_body or text_body


# ============================================================
# 3. IMAP & LINK VISITING
# ============================================================

def move_spam_to_inbox(mail, dest_mailbox, date_filter):
    """Moves recent UNSEEN emails from Spam/Junk folders into the destination mailbox."""
    for folder in COMMON_SPAM_FOLDERS:
        try:
            status, _ = mail.select(folder)
            if status != "OK":
                continue

            status, data = mail.search(None, f'(UNSEEN SINCE "{date_filter}")')
            if status == "OK" and data[0]:
                email_ids = data[0].split()
                print(f"     Moving {len(email_ids)} emails from '{folder}' to '{dest_mailbox}'...")
                for uid in email_ids:
                    res = mail.copy(uid, dest_mailbox)
                    if res[0] == "OK":
                        mail.store(uid, "+FLAGS", "\\Deleted")
                mail.expunge()
        except Exception:
            continue


def visit_url_safely(url, account_proxies, account_ip):
    """
    Visits a URL with 1 retry and allow_redirects=False.
    Returns True if the visit succeeded cleanly, or False if it failed / was blocked.
    """
    response = None
    for attempt in range(2):
        try:
            response = requests.get(
                url,
                headers=HEADERS,
                proxies=account_proxies,
                timeout=8,
                allow_redirects=False,
            )
            break
        except requests.exceptions.RequestException as e:
            if attempt == 0:
                time.sleep(1)
                continue
            print(f"     [Failed via {account_ip}: {e}]")

    if response is None:
        return False

    if response.status_code in (301, 302, 303, 307, 308):
        redirect_url = response.headers.get("Location")
        if redirect_url and any(kw in redirect_url.lower() for kw in UNSUB_URL_KEYWORDS):
            print("     BLOCKED redirect: unsubscribe/opt-out destination")
            return False
        print(f"     [Success - Redirect: {redirect_url}]")
        return True

    if response.status_code == 200:
        print("     [Success]")
        return True

    print(f"     [Warning: Status {response.status_code}]")
    return False


def automate_email_tasks(account_config, general_config, proxy_cycle=None, fallback_ip="Unknown"):
    """Processes one Gmail account: moves spam, filters links, and visits one safe URL per email."""
    email_address = account_config["email_address"]
    app_password = account_config["app_password"]
    imap_server = account_config["imap_server"]
    mailbox = account_config["mailbox"]
    days = general_config["days_to_check"]
    account_name = account_config.get("account_name", email_address)

    print(f"\n--- Processing Account: {account_name} ({email_address}) ---")

    mail = None
    try:
        date_filter = (datetime.date.today() - datetime.timedelta(days=days)).strftime("%d-%b-%Y")
        mail = imaplib.IMAP4_SSL(imap_server, timeout=20)
        mail.login(email_address, app_password)

        # Step 1: Move Spam to Inbox
        move_spam_to_inbox(mail, mailbox, date_filter)

        # Step 2: Search UNSEEN emails in Inbox
        mail.select(mailbox, readonly=False)
        status, data = mail.search(None, f'(UNSEEN SINCE "{date_filter}")')

        if status != "OK" or not data[0]:
            print(f"[{email_address}] No UNSEEN emails found since {date_filter}.")
            return

        email_ids = data[0].split()
        print(f"[{email_address}] Found {len(email_ids)} UNSEEN emails.")

        # Step 3: Extract & filter URLs
        mails_to_act_on = []
        for uid in email_ids:
            status, msg_data_full = mail.fetch(uid, "(RFC822)")
            if status != "OK" or not msg_data_full or not msg_data_full[0]:
                continue

            full_msg = email.message_from_bytes(msg_data_full[0][1])
            email_body = get_email_body(full_msg)
            urls_to_open, found_any_match = extract_and_filter_urls(email_body)

            if found_any_match:
                mails_to_act_on.append((uid, full_msg, urls_to_open))
            else:
                mail.store(uid, "-FLAGS", "\\Seen")
                print(f"  -> {full_msg.get('From', 'Unknown')}: UNREAD (No safe link found).")

        if not mails_to_act_on:
            print(f"[{email_address}] No safe URLs found to open.")
            return

        # Step 4: Lock one verified proxy IP for this account
        if proxy_cycle:
            account_proxies, account_ip = next(proxy_cycle)
            print(f"[{email_address}] Locked verified IP: {account_ip}")
        else:
            account_proxies, account_ip = None, fallback_ip
            print(f"[{email_address}] No working proxies in pool. Using direct IP: {account_ip}")

        # Step 5: Visit one safe URL per email & update read/unread flag
        for uid, full_msg, urls_to_open in mails_to_act_on:
            url = urls_to_open[0]
            print(f"  -> Visiting ({account_ip}): {url}")

            succeeded = visit_url_safely(url, account_proxies, account_ip)
            if succeeded:
                mail.store(uid, "+FLAGS", "\\Seen")
            else:
                mail.store(uid, "-FLAGS", "\\Seen")
                print("     [Kept UNREAD for retry]")

            time.sleep(0.5)

        print(f"[{email_address}] Task completed.")

    except Exception as e:
        print(f"An error occurred with {email_address}: {e}")
    finally:
        if mail and mail.state != "LOGOUT":
            try:
                mail.logout()
            except Exception:
                pass


# ============================================================
# 4. ENTRY POINT
# ============================================================

def main():
    config_file = sys.argv[1] if len(sys.argv) > 1 else "config4.json"
    try:
        print(f"Using config file: {config_file}")
        with open(config_file, "r", encoding="utf-8") as f:
            config = json.load(f)

        general_settings = config["general_settings"]
        raw_proxies = general_settings.get("proxies", []) or fetch_free_proxies()
        working_pool = build_working_proxy_pool(raw_proxies)
        proxy_cycle = itertools.cycle(working_pool) if working_pool else None
        fallback_ip = get_current_ip() if not working_pool else "Unknown"

        for account in config["accounts"]:
            automate_email_tasks(account, general_settings, proxy_cycle, fallback_ip)

    except FileNotFoundError:
        print(f"ERROR: {config_file} not found.")
    except KeyError as e:
        print(f"ERROR: Missing required key in {config_file}: {e}")
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON syntax in {config_file}: {e}")
    except Exception as e:
        print(f"A general script error occurred: {e}")


if __name__ == "__main__":
    main()
