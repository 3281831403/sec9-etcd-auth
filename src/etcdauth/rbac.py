"""etcd style auth: users, roles, key range permissions and the five stage
key request authorizer.

A request walks ``received -> parsed -> user -> ranged -> decided``.
"""

from __future__ import annotations

import copy

STAGES = ("received", "parsed", "user", "ranged", "decided")
PERMS = ("read", "write", "readwrite")
VERBS = ("range", "put", "delete")
WRITE_VERBS = ("put", "delete")
_PERM_VERBS = {
    "read": ("read",),
    "write": ("write",),
    "readwrite": ("read", "write"),
}

NAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
MAX_KEY = 1024


def _name(text, what):
    """Validate a user or role name."""
    if not isinstance(text, str) or not 1 <= len(text) <= 64:
        raise ValueError("%s names hold one to sixty four characters" % what)
    if text[0] in "-_":
        raise ValueError("%s names start with a letter or a digit" % what)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError("%s names allow letters, digits, dash and underscore" % what)
    return text


def _key(text):
    """Validate a key or a range end."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_KEY:
        raise ValueError("keys hold one to one thousand and twenty four characters")
    return text


def parse_user(raw, roles=None):
    """Validate one user entry, optionally against the known role names."""
    if not isinstance(raw, dict) or set(raw) != {"name", "roles", "no_password"}:
        raise ValueError("a user holds name, roles and no_password")
    name = _name(raw["name"], "user")
    if not isinstance(raw["no_password"], bool):
        raise ValueError("no_password is a boolean")
    listed = raw["roles"]
    if not isinstance(listed, (list, tuple)) or len(listed) > 8:
        raise ValueError("a user holds at most eight roles")
    checked = []
    for entry in listed:
        role = _name(entry, "role")
        if role in checked:
            raise ValueError("a user lists a role twice")
        if roles is not None and role not in roles:
            raise ValueError("a user references an unknown role")
        checked.append(role)
    return {"name": name, "roles": checked, "no_password": raw["no_password"]}


def parse_role(raw):
    """Validate one role with its key range permissions."""
    if not isinstance(raw, dict) or set(raw) != {"name", "permissions"}:
        raise ValueError("a role holds name and permissions")
    name = _name(raw["name"], "role")
    listed = raw["permissions"]
    if not isinstance(listed, (list, tuple)) or not 1 <= len(listed) <= 32:
        raise ValueError("a role holds one to thirty two permissions")
    permissions = []
    for entry in listed:
        if not isinstance(entry, dict) or set(entry) != {"perm", "key", "range_end"}:
            raise ValueError("a permission holds perm, key and range_end")
        perm = entry["perm"]
        if perm not in PERMS:
            raise ValueError("unknown permission kind")
        key = _key(entry["key"])
        end = entry["range_end"]
        if end is not None:
            if not isinstance(end, str) or len(end) > MAX_KEY:
                raise ValueError("range ends hold at most one thousand and twenty four characters")
            if end != "" and not key < end:
                raise ValueError("range_end sits strictly after the key")
        permissions.append({"perm": perm, "key": key, "range_end": end})
    return {"name": name, "permissions": permissions}


def parse_auth(doc):
    """Validate a whole auth document."""
    if not isinstance(doc, dict) or set(doc) != {"enabled", "users", "roles"}:
        raise ValueError("an auth document holds enabled, users and roles")
    enabled = doc["enabled"]
    if not isinstance(enabled, bool):
        raise ValueError("enabled is a boolean")
    raw_users = doc["users"]
    if not isinstance(raw_users, (list, tuple)) or len(raw_users) > 64:
        raise ValueError("users are a list of at most sixty four entries")
    raw_roles = doc["roles"]
    if not isinstance(raw_roles, (list, tuple)) or len(raw_roles) > 64:
        raise ValueError("roles are a list of at most sixty four entries")
    roles = {}
    for entry in raw_roles:
        role = parse_role(entry)
        if role["name"] in roles:
            raise ValueError("role names are unique")
        roles[role["name"]] = role
    users = {}
    for entry in raw_users:
        user = parse_user(entry, roles)
        if user["name"] in users:
            raise ValueError("user names are unique")
        users[user["name"]] = user
    if enabled and "root" not in users:
        raise ValueError("an enabled authenticator needs a root user")
    return {"enabled": enabled, "users": users, "roles": roles}


def parse_request(raw):
    """Validate one key request."""
    if not isinstance(raw, dict) or set(raw) != {"user", "verb", "key"}:
        raise ValueError("a request holds user, verb and key")
    user = _name(raw["user"], "user")
    verb = raw["verb"]
    if verb not in VERBS:
        raise ValueError("unknown verb")
    key = raw["key"]
    if not isinstance(key, str) or not 1 <= len(key) <= MAX_KEY:
        raise ValueError("keys hold one to one thousand and twenty four characters")
    return {"user": user, "verb": verb, "key": key}


def key_in_range(rng, key):
    """Report whether a key falls inside a permission range."""
    if not isinstance(rng, dict) or not {"key", "range_end"} <= set(rng):
        raise ValueError("a range holds key and range_end")
    if set(rng) - {"key", "range_end", "perm"}:
        raise ValueError("a range holds key and range_end")
    start = rng["key"]
    end = rng["range_end"]
    if not isinstance(start, str) or not isinstance(key, str):
        raise ValueError("range keys are strings")
    if end is None:
        return key == start
    if end == "":
        return start <= key
    return start <= key < end


def authorize(auth, request):
    """Decide one key request against a parsed auth document."""
    if not isinstance(auth, dict) or set(auth) != {"enabled", "users", "roles"}:
        raise ValueError("authorization needs a parsed auth document")
    wanted_request = parse_request(request)
    if not auth["enabled"]:
        return {"allowed": True, "reason": "auth disabled", "role": None}
    user = auth["users"].get(wanted_request["user"])
    if user is None:
        return {"allowed": False, "reason": "unknown user", "role": None}
    if wanted_request["user"] == "root":
        return {"allowed": True, "reason": "root user", "role": "root"}
    wanted = "write" if wanted_request["verb"] in WRITE_VERBS else "read"
    for role_name in user["roles"]:
        role = auth["roles"][role_name]
        for permission in role["permissions"]:
            if wanted not in _PERM_VERBS[permission["perm"]]:
                continue
            if key_in_range(permission, wanted_request["key"]):
                return {"allowed": True, "reason": "granted", "role": role_name}
    return {"allowed": False, "reason": "no matching permission", "role": None}


def open_request(spec):
    """Open a key request in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != {"auth", "request"}:
        raise ValueError("a spec holds an auth document and a request")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "auth": None,
        "request": None,
        "user": None,
        "decision": None,
        "result": None,
    }


def advance_request(session, stage):
    """Move a key request exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live request")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("request stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["auth"] = parse_auth(state["spec"]["auth"])
        state["request"] = parse_request(state["spec"]["request"])
    elif stage == "user":
        state["user"] = state["auth"]["users"].get(state["request"]["user"])
    elif stage == "ranged":
        state["decision"] = authorize(state["auth"], state["request"])
    else:
        decision = state["decision"]
        request = state["request"]
        state["result"] = {
            "user": request["user"],
            "verb": request["verb"],
            "key": request["key"],
            "allowed": decision["allowed"],
            "reason": decision["reason"],
            "role": decision["role"],
        }
    state["stage"] = stage
    return state


def authorize_key_request(spec):
    """Run the whole key request pipeline and return its result."""
    session = open_request(spec)
    for stage in STAGES[1:]:
        session = advance_request(session, stage)
    return dict(session["result"])