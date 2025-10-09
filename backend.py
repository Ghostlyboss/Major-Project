# backend.py
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import joblib
import pandas as pd
from urllib.parse import urlparse
import os

# --- Config ---
MODEL_PATH = "phishing_model.joblib"  # already in the folder
FEATURE_COLUMNS = [
    'length_url', 'length_hostname', 'ip', 'nb_dots', 'nb_hyphens', 'nb_at',
    'nb_qm', 'nb_and', 'nb_eq', 'nb_underscore', 'nb_tilde', 'nb_percent',
    'nb_slash', 'nb_star', 'nb_colon', 'nb_comma', 'nb_semicolumn',
    'nb_dollar', 'nb_space', 'nb_www', 'nb_com', 'nb_dslash', 'http_in_path',
    'https_token', 'ratio_digits_url', 'ratio_digits_host', 'punycode',
    'port', 'tld_in_path', 'tld_in_subdomain', 'abnormal_subdomain',
    'nb_subdomains', 'prefix_suffix', 'random_domain', 'shortening_service',
    'path_extension', 'nb_redirection', 'nb_external_redirection',
    'length_words_raw', 'char_repeat', 'shortest_words_raw', 'shortest_word_host',
    'shortest_word_path', 'longest_word_host', 'longest_word_path',
    'avg_words_raw', 'avg_word_host', 'avg_word_path', 'phish_hints',
    'domain_in_brand', 'brand_in_subdomain', 'brand_in_path', 'suspecious_tld',
    'statistical_report', 'nb_hyperlinks', 'ratio_intHyperlinks',
    'ratio_extHyperlinks', 'nb_extCSS', 'ratio_extRedirection', 'ratio_extErrors',
    'login_form', 'external_favicon', 'links_in_tags', 'ratio_intMedia',
    'ratio_extMedia', 'iframe', 'popup_window', 'safe_anchor', 'onmouseover',
    'right_clic', 'empty_title', 'domain_in_title', 'domain_with_copyright',
    'whois_registered_domain', 'domain_registration_length', 'domain_age',
    'web_traffic', 'dns_record', 'google_index', 'page_rank'
]

app = Flask(__name__, static_folder='.', static_url_path='/')
CORS(app)  # allow cross-origin for dev

# Load model
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Make sure phishing_model.joblib is present.")
model = joblib.load(MODEL_PATH)

# Safe feature extraction - returns dict with FEATURE_COLUMNS keys
def extract_features(url: str):
    parsed = urlparse(url)
    netloc = parsed.netloc or ""
    path = parsed.path or ""
    # helper safe lengths
    len_url = len(url) if url else 0
    len_netloc = len(netloc)
    digits_url = sum(c.isdigit() for c in url) if len_url > 0 else 0
    digits_netloc = sum(c.isdigit() for c in netloc) if len_netloc > 0 else 0
    # produce features — fill other features with 0 by default
    features = {
        'length_url': len_url,
        'length_hostname': len_netloc,
        'ip': 1 if netloc.replace('.', '').isdigit() and netloc.count('.') == 3 else 0,
        'nb_dots': url.count('.'),
        'nb_hyphens': url.count('-'),
        'nb_at': url.count('@'),
        'nb_qm': url.count('?'),
        'nb_and': url.count('&'),
        'nb_eq': url.count('='),
        'nb_underscore': url.count('_'),
        'nb_tilde': url.count('~'),
        'nb_percent': url.count('%'),
        'nb_slash': url.count('/'),
        'nb_star': url.count('*'),
        'nb_colon': url.count(':'),
        'nb_comma': url.count(','),
        'nb_semicolumn': url.count(';'),
        'nb_dollar': url.count('$'),
        'nb_space': url.count(' '),
        'nb_www': url.lower().count('www'),
        'nb_com': url.lower().count('.com'),
        'nb_dslash': url.count('//'),
        'http_in_path': 1 if 'http' in path.lower() else 0,
        'https_token': 1 if 'https' in netloc.lower() else 0,
        'ratio_digits_url': (digits_url / len_url) if len_url > 0 else 0,
        'ratio_digits_host': (digits_netloc / len_netloc) if len_netloc > 0 else 0,
        # placeholders for the rest - keep zero so DataFrame columns match
        'punycode': 0, 'port': 0, 'tld_in_path': 0, 'tld_in_subdomain': 0,
        'abnormal_subdomain': 0, 'nb_subdomains': 0, 'prefix_suffix': 0,
        'random_domain': 0, 'shortening_service': 0, 'path_extension': 0,
        'nb_redirection': 0, 'nb_external_redirection': 0, 'length_words_raw': 0,
        'char_repeat': 0, 'shortest_words_raw': 0, 'shortest_word_host': 0,
        'shortest_word_path': 0, 'longest_word_host': 0, 'longest_word_path': 0,
        'avg_words_raw': 0, 'avg_word_host': 0, 'avg_word_path': 0, 'phish_hints': 0,
        'domain_in_brand': 0, 'brand_in_subdomain': 0, 'brand_in_path': 0,
        'suspecious_tld': 0, 'statistical_report': 0, 'nb_hyperlinks': 0,
        'ratio_intHyperlinks': 0, 'ratio_extHyperlinks': 0, 'nb_extCSS': 0,
        'ratio_extRedirection': 0, 'ratio_extErrors': 0, 'login_form': 0,
        'external_favicon': 0, 'links_in_tags': 0, 'ratio_intMedia': 0,
        'ratio_extMedia': 0, 'iframe': 0, 'popup_window': 0, 'safe_anchor': 0,
        'onmouseover': 0, 'right_clic': 0, 'empty_title': 0, 'domain_in_title': 0,
        'domain_with_copyright': 0, 'whois_registered_domain': 0,
        'domain_registration_length': 0, 'domain_age': 0, 'web_traffic': 0,
        'dns_record': 0, 'google_index': 0, 'page_rank': 0
    }
    # ensure all FEATURE_COLUMNS present
    for col in FEATURE_COLUMNS:
        features.setdefault(col, 0)
    return features

# Serve main page (index.html) and static assets directly (index.html is in same folder)
@app.route("/", methods=["GET"])
def root():
    return send_from_directory(".", "index.html")

# serve other static files (style.css, app.js, etc.)
@app.route("/<path:filename>", methods=["GET"])
def static_files(filename):
    if os.path.exists(filename):
        return send_from_directory(".", filename)
    return ("Not Found", 404)

# Prediction endpoint expects JSON: { "url": "https://..." }
@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(force=True)
        url = data.get("url", "").strip()
        if not url:
            return jsonify({"error": "No url provided"}), 400

        features = extract_features(url)
        # build DataFrame respecting column order
        df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
        # Predict probability if available
        if hasattr(model, "predict_proba"):
            proba = float(model.predict_proba(df)[0][1])
        else:
            # fallback: use predict and give binary 0/1 (no probability)
            proba = None
        pred = model.predict(df)[0]
        label = "Phishing" if int(pred) == 1 or str(pred).lower() == "phishing" else "Legitimate"
        details = f"Model predicted {label}"
        return jsonify({"url": url, "prediction": label, "probability": proba, "details": details})
    except Exception as e:
        # return error message for debugging in dev
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    # for local dev, host on 0.0.0.0:5000 (or keep defaults)
    app.run(host="127.0.0.1", port=5000, debug=True)
