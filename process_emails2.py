import imaplib
import email
import re
import datetime
import requests
import json
import sys
import time
import itertools
from bs4 import BeautifulSoup
from urllib.parse import urlparse

# URL Regex: Finds standard URLs (http/https) OR links inside href="..."
URL_PATTERN = re.compile(
    r'(https?://\S+)'
    r'|'
    r'<a\s+href=[\'"]?([^\'" >]+)',
    re.IGNORECASE
)

# ---------- UNSUBSCRIBE DETECTION ----------
UNSUB_TEXT = {"unsubscribe", "unsub", "opt out", "opt-out", "optout",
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
              "click here to unsubscribe"}

UNSUB_URL_KEYWORDS = {"unsubscribe", "optout", "opt-out", "opt_out",
                      "remove", "unsub", "unfollow", "email-preferences",
                      "manage-preferences", "manage_preferences",
                      "mailing/unsubscribe", "lists/unsubscribe",
                      "preference-center", "preferencecenter",
                      "preference_center", "subscription-center",
                      "subscriptioncenter", "communication-preferences",
                      "email-settings"}

# List of common Spam folder names to check
COMMON_SPAM_FOLDERS = [
    "[Gmail]/Spam",  # Gmail
    "Spam",          # General
]

# --- URL Inclusion Keywords ---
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
    "federalcontractcenter", "federalfilingsupport", "fedcontractingcenters", "u116455743"
]
# Pre-process keywords for case-insensitive matching
URL_INCLUSION_KEYWORDS_LOWER = [k.lower() for k in URL_INCLUSION_KEYWORDS]

# ------------------- Proxy & IP Helper Functions -------------------

def fetch_free_proxies():
    """Fetches a list of free HTTP proxies from ProxyScrape API."""
    url = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=protocolipport&format=text"
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            proxies = [line.strip() for line in resp.text.splitlines() if line.strip()]
            print(f"[Proxy] Fetched {len(proxies)} free proxies.")
            return proxies
    except Exception as e:
        print(f"[Proxy] Failed to fetch free proxies: {e}")
    return []


def get_current_ip(proxies=None):
    """Checks the public IP address being used (with or without a proxy)."""
    try:
        resp = requests.get("https://api.ipify.org?format=json", proxies=proxies, timeout=5)
        if resp.status_code == 200:
            return resp.json().get("ip", "Unknown")
    except Exception:
        pass
    return "Could not verify IP"


def get_working_proxy(proxy_cycle, max_checks=40):
    """Finds one alive proxy to lock onto a single Gmail account."""
    if not proxy_cycle:
        return None, get_current_ip(None)

    for _ in range(max_checks):
        proxy_url = next(proxy_cycle)
        proxies = {"http": proxy_url, "https": proxy_url}
        ip_used = get_current_ip(proxies)
        if ip_used != "Could not verify IP":
            return proxies, ip_used

    return None, "Could not find working proxy"

# ------------------- Helper Functions -------------------

def _looks_like_unsub(a, href_lower):
    """Multiple independent unsubscribe checks (checks only the link itself)."""
    text = a.get_text(" ", strip=True).lower()
    if any(kw in text for kw in UNSUB_TEXT):
        return True

    for attr in ("aria-label", "title"):
        val = (a.get(attr) or "").strip().lower()
        if val and any(kw in val for kw in UNSUB_TEXT):
            return True

    for img in a.find_all("img"):
        alt = (img.get("alt") or "").strip().lower()
        if alt and any(kw in alt for kw in UNSUB_TEXT):
            return True

    if any(kw in href_lower for kw in UNSUB_URL_KEYWORDS):
        return True

    return False


def _looks_like_resource(url):
    """Skip technical resources rather than treating them as webpage links."""
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()

        if hostname in {"fonts.googleapis.com", "fonts.gstatic.com"}:
            return True

        resource_extensions = (
            ".css", ".js", ".jpg", ".jpeg", ".png", ".gif",
            ".webp", ".svg", ".ico", ".woff", ".woff2",
            ".ttf", ".otf", ".mp3", ".mp4"
        )
        return path.endswith(resource_extensions)
    except Exception:
        return True


def extract_and_filter_urls(message_body):
    """
    Finds the best genuine non-unsubscribe webpage link.
    Prioritizes URL_INCLUSION_KEYWORDS first, then falls back to the
    first safe non-unsubscribe HTTP/HTTPS link.
    """
    soup = BeautifulSoup(message_body, "html.parser")
    safe_links = []

    # Check every HTML link in document order.
    for a in soup.find_all("a", href=True):
        url = a.get("href", "").strip()

        if not url:
            continue
        if not url.lower().startswith(("http://", "https://")):
            continue

        url = url.rstrip("'\">.")
        href_lower = url.lower()

        if _looks_like_unsub(a, href_lower):
            print(f"     BLOCKED unsubscribe/opt-out link: {url}")
            continue

        if _looks_like_resource(url):
            print(f"     SKIPPED resource link: {url}")
            continue

        # Immediately return if it matches a priority keyword
        if any(kw in href_lower for kw in URL_INCLUSION_KEYWORDS_LOWER):
            print(f"     ✓ Selected keyword-matched safe link: {url}")
            return [url], True

        safe_links.append(url)

    if safe_links:
        print(f"     ✓ Selected first safe link: {safe_links[0]}")
        return [safe_links[0]], True

    # Plain-text fallback.
    plain_text = soup.get_text(" ", strip=True)
    text_urls = re.findall(
        r"https?://[^\s<>\"']+",
        plain_text,
        re.IGNORECASE
    )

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
            print(f"     SKIPPED resource URL: {url}")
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
    """Safely extracts the HTML (preferred) or plain-text body with proper encoding."""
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


def move_spam_to_inbox(mail, dest_mailbox, date_filter):
    """
    Iterates through common spam folder names. If found, moves UNSEEN mails
    to the destination mailbox (usually INBOX).
    """
    print("  -> Checking Spam/Junk folders to move emails...")

    for folder in COMMON_SPAM_FOLDERS:
        try:
            # Try to select the spam folder
            status, _ = mail.select(folder)
            if status != 'OK':
                continue  # Folder doesn't exist on this server, try next

            # Search for unseen emails in this spam folder
            search_criteria = f'(UNSEEN SINCE "{date_filter}")'
            status, data = mail.search(None, search_criteria)

            if status == 'OK' and data[0]:
                email_ids = data[0].split()
                count = len(email_ids)
                print(f"     Found {count} emails in '{folder}'. Moving to '{dest_mailbox}'...")

                for uid in email_ids:
                    # 1. Copy to Inbox
                    res = mail.copy(uid, dest_mailbox)
                    if res[0] == 'OK':
                        # 2. Mark as Deleted in Spam (only if copy succeeded)
                        mail.store(uid, '+FLAGS', '\\Deleted')

                # 3. Permanently remove deleted emails from Spam
                mail.expunge()

        except Exception:
            # Just continue to the next folder if something fails
            continue

# ------------------- Core Automation Logic -------------------

def automate_email_tasks(account_config, general_config, proxy_cycle=None):
    """Connects to one email account, MOVES SPAM, then filters and processes."""

    email_address = account_config['email_address']
    app_password = account_config['app_password']
    imap_server = account_config['imap_server']
    mailbox = account_config['mailbox']  # Usually "INBOX"
    days = general_config['days_to_check']

    print(f"\n--- Processing Account: {account_config.get('account_name', email_address)} ({email_address}) ---")

    try:
        date_filter = (datetime.date.today() - datetime.timedelta(days=days)).strftime("%d-%b-%Y")
        mail = imaplib.IMAP4_SSL(imap_server)
        mail.login(email_address, app_password)

        # --- STEP 1: Move Spam to Inbox ---
        move_spam_to_inbox(mail, mailbox, date_filter)

        # --- STEP 2: Select Inbox and Process ---
        mail.select(mailbox, readonly=False)

        search_criteria = f'(UNSEEN SINCE "{date_filter}")'
        status, data = mail.search(None, search_criteria)

        if status != 'OK' or not data[0]:
            print(f"[{email_address}] No UNSEEN emails found in {mailbox} since {date_filter}.")
            mail.logout()
            return

        email_ids = data[0].split()
        print(f"[{email_address}] Found {len(email_ids)} UNSEEN emails to process in {mailbox}.")

        mails_to_act_on = []

        # Fetch, Filter, and Set Flags
        for uid in email_ids:
            status, msg_data_full = mail.fetch(uid, '(RFC822)')
            full_msg = email.message_from_bytes(msg_data_full[0][1])

            email_body = get_email_body(full_msg)

            urls_to_open, found_any_match = extract_and_filter_urls(email_body)

            if found_any_match:
                mail.store(uid, '+FLAGS', '\\Seen')
                mails_to_act_on.append((uid, full_msg, urls_to_open))
            else:
                mail.store(uid, '-FLAGS', '\\Seen')
                print(f"  -> Email from {full_msg.get('From', 'Unknown')}. Marking as UNREAD (No safe link found).")

        # Visit exactly ONE genuine non-unsubscribe URL per email.
        if mails_to_act_on:
            print(
                f"\n[{email_address}] Visiting one safe URL per email "
                f"for {len(mails_to_act_on)} emails."
            )

            # Pick ONE working proxy for this entire Gmail account
            account_proxies, account_ip = get_working_proxy(proxy_cycle)
            if account_proxies:
                print(f"[{email_address}] Locked IP for this account: {account_ip}")
            else:
                print(f"[{email_address}] No working proxy found. Falling back to direct IP.")
                account_ip = get_current_ip(None)

            for uid, full_msg, urls_to_open in mails_to_act_on:
                print(
                    f"\n  -> Email from {full_msg.get('From', 'Unknown')}, "
                    f"Subject: {full_msg.get('Subject', 'No Subject')}"
                )

                if not urls_to_open:
                    continue

                url = urls_to_open[0]
                print(f"     -> IP Address: {account_ip} | Visiting: {url}")

                headers = {
                    "User-Agent": (
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/120.0.0.0 Safari/537.36"
                    )
                }

                response = None
                for attempt in range(2):
                    try:
                        response = requests.get(
                            url,
                            headers=headers,
                            proxies=account_proxies,
                            timeout=15,
                            allow_redirects=False
                        )
                        break
                    except requests.exceptions.RequestException as e:
                        if attempt == 0:
                            time.sleep(2)
                            continue
                        print(f"        [Failed to visit URL via {account_ip}: {e}]")

                if response is None:
                    time.sleep(1)
                    continue

                if response.status_code in (301, 302, 303, 307, 308):
                    redirect_url = response.headers.get("Location")

                    if redirect_url:
                        redirect_lower = redirect_url.lower()

                        if any(
                            keyword in redirect_lower
                            for keyword in UNSUB_URL_KEYWORDS
                        ):
                            print(
                                "        BLOCKED redirect: "
                                "unsubscribe/opt-out destination"
                            )
                        else:
                            print(
                                f"        [Redirect detected: "
                                f"{redirect_url}]"
                            )
                    else:
                        print("        [Redirect without Location header]")

                elif response.status_code == 200:
                    print("        [Success]")
                else:
                    print(
                        f"        [Warning: Status "
                        f"{response.status_code}]"
                    )

                time.sleep(1)

        else:
            print(f"[{email_address}] No safe URLs found to open.")

        mail.logout()
        print(f"\n[{email_address}] Task completed successfully.")

    except Exception as e:
        print(f"An error occurred with {email_address}: {e}")
    finally:
        if 'mail' in locals() and mail and mail.state != 'LOGOUT':
            try:
                mail.logout()
            except Exception:
                pass


if __name__ == "__main__":
    config_file = sys.argv[1] if len(sys.argv) > 1 else 'config4.json'
    try:
        print(f'Using config file: {config_file}')
        with open(config_file, 'r') as f:
            config = json.load(f)

        general_settings = config['general_settings']

        # Load proxies from config file if provided, otherwise fetch free ones ONCE
        proxy_list = general_settings.get('proxies', [])
        if not proxy_list:
            proxy_list = fetch_free_proxies()

        proxy_cycle = itertools.cycle(proxy_list) if proxy_list else None

        for account in config['accounts']:
            automate_email_tasks(account, general_settings, proxy_cycle)

    except FileNotFoundError:
        print(f"ERROR: {config_file} not found. Please create the file with your account details.")
    except KeyError as e:
        print(f"ERROR: Missing required key in {config_file}: {e}. Check that all required settings are present.")
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON syntax in {config_file}: {e}. Use an online JSON validator to check your file.")
    except Exception as e:
        print(f"A general script error occurred: {e}")
