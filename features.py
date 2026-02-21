import socket
import ssl
import whois
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from datetime import datetime


def get_soup(url):
    try:
        response = requests.get(url, timeout=5)
        return BeautifulSoup(response.text, "html.parser")
    except:
        return None


def having_ip(domain):
    try:
        socket.inet_aton(domain)
        return 1
    except:
        return -1


def url_length(url):
    return 1 if len(url) >= 54 else -1


def having_at_symbol(url):
    return 1 if "@" in url else -1


def double_slash_redirecting(url):
    return 1 if url.count("//") > 1 else -1


def prefix_suffix(domain):
    return 1 if "-" in domain else -1


def having_subdomain(domain):
    dots = domain.count(".")
    if dots == 1:
        return -1
    elif dots == 2:
        return 0
    else:
        return 1


def ssl_final_state(url):
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        context = ssl.create_default_context()
        with context.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(3)
            s.connect((hostname, 443))
        return -1
    except:
        return 1


def domain_age(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        age = (datetime.now() - creation).days
        return -1 if age > 365 else 1
    except:
        return 1


def dns_record(domain):
    try:
        socket.gethostbyname(domain)
        return -1
    except:
        return 1


def request_url_feature(soup, domain):
    if not soup:
        return 1
    tags = soup.find_all(['img', 'audio', 'embed', 'iframe'])
    total = len(tags)
    external = 0
    for tag in tags:
        if tag.get("src") and domain not in tag.get("src"):
            external += 1
    if total == 0:
        return -1
    percentage = external / total
    return 1 if percentage > 0.5 else -1


def anchor_url_feature(soup, domain):
    if not soup:
        return 1
    anchors = soup.find_all("a")
    total = len(anchors)
    external = 0
    for tag in anchors:
        if tag.get("href") and domain not in tag.get("href"):
            external += 1
    if total == 0:
        return -1
    percentage = external / total
    return 1 if percentage > 0.5 else -1


def iframe_feature(soup):
    if not soup:
        return 1
    if soup.find_all("iframe"):
        return 1
    return -1


def sfh_feature(soup, domain):
    if not soup:
        return 1
    forms = soup.find_all("form")
    for form in forms:
        action = form.get("action")
        if action is None or domain not in action:
            return 1
    return -1


def suspicious_words(domain):
    suspicious = ["login", "verify", "secure", "account", "update", "bank", "confirm"]
    for word in suspicious:
        if word in domain.lower():
            return 1
    return -1


def https_token(domain):
    if "https" in domain.lower():
        return 1
    return -1


def extract_features(url):
    parsed = urlparse(url)
    domain = parsed.netloc
    soup = get_soup(url)

    features = [
        having_ip(domain),
        url_length(url),
        -1,
        having_at_symbol(url),
        double_slash_redirecting(url),
        prefix_suffix(domain),
        having_subdomain(domain),
        ssl_final_state(url),
        -1,
        -1,
        -1,
        https_token(domain),
        request_url_feature(soup, domain),
        anchor_url_feature(soup, domain),
        -1,
        sfh_feature(soup, domain),
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        iframe_feature(soup),
        domain_age(domain),
        dns_record(domain),
        -1,
        -1,
        -1,
        -1,
        suspicious_words(domain)
    ]

    return features
