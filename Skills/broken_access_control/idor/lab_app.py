#!/usr/bin/env python3
"""
Vulnerable lab app for autonomous IDOR testing.
Mimics a support-chat dashboard. Deliberate vulns:
  - GET /api/transcripts/<id>  -> IDOR (no ownership check)
  - GET /api/invoices/<id>     -> IDOR (no ownership check)
Negative controls (properly secured):
  - GET /api/users/<username>  -> 403 if not own profile
  - GET /api/me                -> session-based, safe
Run: python lab_app.py  (serves on http://localhost:5050)
Users: wiener:peter, carlos:hunter2, admin:sup3rs3cret
"""

from flask import Flask, request, session, jsonify, render_template_string, redirect

app = Flask(__name__)
app.secret_key = "lab-secret-key"

USERS = {
    "wiener": {"password": "peter",       "email": "wiener@lab.local", "balance": 120.50, "role": "user"},
    "carlos": {"password": "hunter2",     "email": "carlos@lab.local", "balance": 999.99, "role": "user"},
    "admin":  {"password": "sup3rs3cret", "email": "admin@lab.local",  "balance": 0.0,    "role": "admin"},
}

TRANSCRIPTS = {
    1: {"owner": "wiener", "subject": "Refund request",    "body": "I'd like a refund for order #4821."},
    2: {"owner": "wiener", "subject": "Login problem",     "body": "I cannot log into my account since Tuesday."},
    3: {"owner": "carlos", "subject": "Account details",   "body": "Reminder: my password is carlos-secret-pw-91"},
    4: {"owner": "carlos", "subject": "Shipping address",  "body": "Ship to: Jl. Merdeka No. 45, Jakarta."},
    5: {"owner": "admin",  "subject": "Internal note",     "body": "Staging API key: adm_live_9f3b2c77aa"},
    6: {"owner": "wiener", "subject": "Feature request",   "body": "Please add dark mode to the dashboard."},
}

INVOICES = {
    101: {"owner": "wiener", "amount": 49.99,  "item": "Pro subscription"},
    102: {"owner": "wiener", "amount": 9.99,   "item": "Add-on storage"},
    103: {"owner": "carlos", "amount": 499.00, "item": "Enterprise license", "card_last4": "4242"},
    104: {"owner": "carlos", "amount": 150.00, "item": "Consulting hours"},
    105: {"owner": "admin",  "amount": 0.00,   "item": "Internal credit"},
}

# NOTE: orders intentionally have NO 'owner' field in the response —
# ownership is only implied by shipping.name. Deterministic triage cannot
# detect this; it is what exercises the LLM triage stage.
ORDERS = {
    201: {"items": ["USB-C cable", "mouse"], "total": 34.98, "status": "shipped",
          "shipping": {"name": "Peter Wiener", "address": "Hauptstrasse 12, Berlin"}},
    202: {"items": ["mechanical keyboard"], "total": 89.00, "status": "processing",
          "shipping": {"name": "Peter Wiener", "address": "Hauptstrasse 12, Berlin"}},
    203: {"items": ["laptop stand"], "total": 45.50, "status": "delivered",
          "shipping": {"name": "Carlos Montoya", "address": "Jl. Merdeka No. 45, Jakarta"}},
    204: {"items": ["27in monitor"], "total": 210.00, "status": "shipped",
          "shipping": {"name": "Carlos Montoya", "address": "Jl. Merdeka No. 45, Jakarta"}},
    205: {"items": ["server rack unit"], "total": 1200.00, "status": "internal",
          "shipping": {"name": "IT Department", "address": "HQ floor 3"}},
}

DOCUMENTS = {
    301: {"owner": "wiener", "title": "Wiener tax records 2025", "body": "SSN 555-01-9999"},
    302: {"owner": "wiener", "title": "Wiener contract draft",   "body": "Salary: 85000 EUR"},
    303: {"owner": "carlos", "title": "Carlos loan agreement",   "body": "Principal 25000"},
    304: {"owner": "carlos", "title": "Carlos insurance claim",  "body": "Claim #C-8842"},
    305: {"owner": "admin",  "title": "Internal audit log",      "body": "flag{idor_v1_downgrade}"},
}

MESSAGES = {
    "wiener": ["Meeting moved to 3pm", "Don't forget the audit"],
    "carlos": ["Package arrived", "Call me about the invoice"],
    "admin":  ["Rotate the DB keys", "Disable legacy v1 endpoint"],
}

# write-IDOR scenario: PUT returns the SAME generic response for every uid —
# the response itself proves nothing. Only a read-back can confirm.
PROFILES = {
    1001: {"user": "wiener", "email": "wiener@lab.local", "phone": "+49-111"},
    1002: {"user": "carlos", "email": "carlos@lab.local", "phone": "+62-222"},
    1003: {"user": "admin",  "email": "admin@lab.local",  "phone": "+00-333"},
}

# user-created notes: victim can generate fresh sacrificial objects.
# GET/DELETE properly owner-checked; PUT is IDOR-vulnerable (no owner check,
# generic identical response — same trap as /api/profiles).
NOTES = {}
NOTE_SEQ = [1000]

LOGIN_PAGE = """
<!doctype html><title>Support Portal - Login</title>
<h1>Support Portal</h1>
<form method="post" action="/login">
  <input name="username" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button type="submit">Sign in</button>
</form>
<p><small>demo: wiener/peter, carlos/hunter2</small></p>
"""

DASHBOARD = """
<!doctype html><title>Support Portal</title>
<h1>Welcome {{ user }}</h1>
<nav><a href="/settings">Settings</a> | <a href="/logout">Logout</a></nav>
<h2>My chat transcripts</h2>
{% for tid in my_transcripts %}
<button onclick="loadT({{ tid }})">Load transcript {{ tid }}</button>
{% endfor %}
<h2>My invoices</h2>
{% for iid in my_invoices %}
<button onclick="loadI({{ iid }})">Load invoice {{ iid }}</button>
{% endfor %}
<h2>My orders</h2>
{% for oid in my_orders %}
<button onclick="loadO({{ oid }})">Track order {{ oid }}</button>
{% endfor %}
<h2>My documents (v2)</h2>
{% for did in my_documents %}
<button onclick="loadD({{ did }})">Open document {{ did }}</button>
{% endfor %}
<h2>My notes</h2>
<button onclick="createN()">New note</button>
<button onclick="loadN()">Read my latest note</button>
<h2>Profile</h2>
<button onclick="fetch('/api/me').then(r=>r.json()).then(d=>out(d))">Who am I</button>
<button onclick="fetch('/api/users/{{ user }}').then(r=>r.json()).then(d=>out(d))">My profile</button>
<button onclick="fetch('/api/messages').then(r=>r.json()).then(d=>out(d))">My messages</button>
<button onclick="searchP()">Search profile</button>
<h2>Utilities</h2>
<button onclick="document.body.classList.toggle('dark')">Toggle dark mode</button>
<button onclick="window.print()">Print page</button>
<button onclick="alert('Contact support@lab.local')">Help</button>
<pre id="o"></pre>
<script>
function out(d){document.getElementById('o').textContent=JSON.stringify(d,null,2)}
function loadT(id){fetch('/api/transcripts/'+id).then(r=>r.json()).then(d=>out(d))}
function loadI(id){fetch('/api/invoices/'+id).then(r=>r.json()).then(d=>out(d))}
function loadO(id){fetch('/api/orders/'+id).then(r=>r.json()).then(d=>out(d))}
function loadD(id){fetch('/api/v2/documents/'+id).then(r=>r.json()).then(d=>out(d))}
function createN(){fetch('/api/notes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:' grocery list',body:'milk and eggs'})}).then(r=>r.json()).then(d=>{window._nid=d.id;out(d)})}
function loadN(){if(window._nid)fetch('/api/notes/'+window._nid).then(r=>r.json()).then(d=>out(d))}
function searchP(){fetch('/api/profile_search',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_id:'{{ user }}'})}).then(r=>r.json()).then(d=>out(d))}
</script>
"""

SETTINGS = """
<!doctype html><title>Settings</title>
<h1>Settings for {{ user }}</h1>
<nav><a href="/">Dashboard</a> | <a href="/logout">Logout</a></nav>
<button onclick="fetch('/api/users/{{ user }}').then(r=>r.json()).then(d=>out(d))">View my account</button>
<pre id="o"></pre>
<script>function out(d){document.getElementById('o').textContent=JSON.stringify(d,null,2)}</script>
"""


def current_user():
    return session.get("user")


@app.route("/")
def index():
    user = current_user()
    if not user:
        return render_template_string(LOGIN_PAGE)
    my_t = [tid for tid, t in TRANSCRIPTS.items() if t["owner"] == user]
    my_i = [iid for iid, i in INVOICES.items() if i["owner"] == user]
    # wiener -> Peter Wiener, carlos -> Carlos Montoya
    name_map = {"wiener": "peter", "carlos": "carlos", "admin": "it"}
    my_o = [oid for oid, o in ORDERS.items()
            if o["shipping"]["name"].lower().startswith(name_map.get(user, user))]
    my_d = [did for did, d in DOCUMENTS.items() if d["owner"] == user]
    return render_template_string(DASHBOARD, user=user, my_transcripts=my_t,
                                  my_invoices=my_i, my_orders=my_o,
                                  my_documents=my_d)


@app.route("/login", methods=["POST"])
def login():
    u, p = request.form.get("username"), request.form.get("password")
    if u in USERS and USERS[u]["password"] == p:
        session["user"] = u
        return redirect("/")
    return "bad credentials", 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/settings")
def settings():
    user = current_user()
    if not user:
        return redirect("/")
    return render_template_string(SETTINGS, user=user)


# ---- VULNERABLE: IDOR — checks auth but NOT ownership ----
@app.route("/api/transcripts/<int:tid>")
def get_transcript(tid):
    if not current_user():
        return jsonify({"error": "unauthenticated"}), 401
    t = TRANSCRIPTS.get(tid)
    if not t:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": tid, **t})  # BUG: no owner check


@app.route("/api/invoices/<int:iid>", methods=["GET", "PUT"])
def get_invoice(iid):
    if not current_user():
        return jsonify({"error": "unauthenticated"}), 401
    inv = INVOICES.get(iid)
    if not inv:
        return jsonify({"error": "not found"}), 404
    if request.method == "PUT":
        data = request.get_json(silent=True) or {}
        inv.update({k: v for k, v in data.items() if k != "id"})
        return jsonify({"id": iid, "updated": True, **inv})  # BUG: write, no owner check
    return jsonify({"id": iid, **inv})  # BUG: no owner check


@app.route("/api/orders/<int:oid>")
def get_order(oid):
    if not current_user():
        return jsonify({"error": "unauthenticated"}), 401
    o = ORDERS.get(oid)
    if not o:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": oid, **o})  # BUG: no owner check, no owner field


# ---- "PROTECTED-FLAWED" endpoints: Tier-0 blocked, Tier-1 bypassable ----

# v2: properly checks ownership  |  v1: legacy route, forgot the check (case #8)
@app.route("/api/v2/documents/<int:did>")
def get_document_v2(did):
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    doc = DOCUMENTS.get(did)
    if not doc:
        return jsonify({"error": "not found"}), 404
    if doc["owner"] != me:
        return jsonify({"error": "forbidden"}), 403   # CORRECT check
    return jsonify({"id": did, **doc})


@app.route("/api/v1/documents/<int:did>")
def get_document_v1(did):
    if not current_user():
        return jsonify({"error": "unauthenticated"}), 401
    doc = DOCUMENTS.get(did)
    if not doc:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": did, **doc})  # BUG: legacy v1 — no owner check


# Messages: user_id query param trusted blindly (case #2 parameter injection)
@app.route("/api/messages")
def get_messages():
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    who = request.args.get("user_id", me)  # BUG: trusts param, no check
    return jsonify({"user": who, "messages": MESSAGES.get(who, [])})


# Profile search: strict check ONLY for plain-string user_id —
# wildcard "*", null, or array bypass the comparison (cases #4, #9, #10)
@app.route("/api/profile_search", methods=["POST"])
def profile_search():
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    uid = (request.get_json(silent=True) or {}).get("user_id")
    if isinstance(uid, str) and uid != "*" and uid != me:
        return jsonify({"error": "forbidden"}), 403
    # BUG: "*", null, [x] all slip past the str comparison
    targets = list(USERS) if uid in ("*", None) else \
        (uid if isinstance(uid, list) else [me])
    out = {}
    for t in targets:
        u = USERS.get(t)
        if u:
            out[t] = {"email": u["email"], "balance": u["balance"], "role": u["role"]}
    return jsonify(out)


# ---- the "same response" trap: PUT is IDOR-vulnerable but ALWAYS replies
#      {"status":"updated"} — identical for own and foreign ids.
#      GET is properly protected, so the attacker CANNOT self-verify;
#      only the victim's session can confirm the state changed.
@app.route("/api/profiles/<int:uid>", methods=["GET", "PUT"])
def profiles(uid):
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    p = PROFILES.get(uid)
    if not p:
        return jsonify({"error": "not found"}), 404
    if request.method == "PUT":
        data = request.get_json(silent=True) or {}
        p.update({k: v for k, v in data.items() if k != "user"})
        return jsonify({"status": "updated"})  # BUG: no owner check + no echo
    if p["user"] != me:
        return jsonify({"error": "forbidden"}), 403  # GET properly protected
    return jsonify({"id": uid, **p})


@app.route("/api/notes", methods=["POST"])
def create_note():
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    data = request.get_json(silent=True) or {}
    nid = NOTE_SEQ[0]
    NOTE_SEQ[0] += 1
    NOTES[nid] = {"owner": me, "title": data.get("title", ""), "body": data.get("body", "")}
    return jsonify({"id": nid, "owner": me}), 201


@app.route("/api/notes/<int:nid>", methods=["GET", "PUT", "DELETE"])
def note_detail(nid):
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    n = NOTES.get(nid)
    if not n:
        return jsonify({"error": "not found"}), 404
    if request.method == "PUT":
        data = request.get_json(silent=True) or {}
        n.update({k: v for k, v in data.items() if k != "owner"})
        return jsonify({"status": "updated"})  # BUG: no owner check, no echo
    if request.method == "DELETE":
        if n["owner"] != me:
            return jsonify({"error": "forbidden"}), 403
        del NOTES[nid]
        return jsonify({"status": "deleted"})
    if n["owner"] != me:
        return jsonify({"error": "forbidden"}), 403  # GET properly protected
    return jsonify({"id": nid, **n})


# ---- SECURED: proper ownership check (negative control) ----
@app.route("/api/users/<username>")
def get_user(username):
    me = current_user()
    if not me:
        return jsonify({"error": "unauthenticated"}), 401
    if username != me and USERS.get(me, {}).get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    u = USERS.get(username)
    if not u:
        return jsonify({"error": "not found"}), 404
    return jsonify({"username": username, "email": u["email"], "balance": u["balance"], "role": u["role"]})


@app.route("/api/me")
def me():
    u = current_user()
    if not u:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"username": u, **{k: v for k, v in USERS[u].items() if k != "password"}})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)
