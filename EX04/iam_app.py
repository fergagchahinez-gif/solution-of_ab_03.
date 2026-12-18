"""
Exercise 03 - Identity and Access Management (IAM) - educational simulation.
Menu-driven application managing users, roles and permissions.
No passwords are stored. Run:  python3 iam_app.py        (interactive menu)
                               python3 iam_app.py --demo (runs the lab tasks 1-5)
"""
import re
import sys
from datetime import datetime

# ---------------------------------------------------------------- data stores
PERMISSIONS = {  # role -> set of permissions (least privilege per role)
    "Student": {"view_courses", "submit_assignments", "view_own_grades", "borrow_books"},
    "Teacher": {"view_courses", "publish_content", "grade_assignments",
                "view_class_lists", "borrow_books"},
    "Administrator": {"manage_users", "assign_roles", "view_audit_log",
                      "view_all_records", "manage_courses"},
}
USERS = {}      # user_id -> {"name", "role", "department", "status", "created"}
AUDIT_LOG = []  # list of dicts (append-only)

ID_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")
ALLOWED_STATUS = {"active", "on_leave"}   # "inactive" is only set through option 5
ACTOR = "admin"                           # the operator running the application


def log(action, target, details, result="SUCCESS"):
    AUDIT_LOG.append({
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "actor": ACTOR, "action": action, "target": target,
        "details": details, "result": result,
    })


# ------------------------------------------------------------- core functions
def create_user(uid, name, role, department):
    uid = uid.strip()
    if not ID_PATTERN.match(uid):
        log("CREATE_USER", uid, "invalid identifier format", "FAILED")
        return False, "Invalid identifier (3-20 letters, digits or underscore)."
    if uid in USERS:
        log("CREATE_USER", uid, "identifier already exists", "FAILED")
        return False, f"Identifier '{uid}' already exists."
    if role not in PERMISSIONS:
        log("CREATE_USER", uid, f"invalid role '{role}'", "FAILED")
        return False, f"Invalid role. Choose from: {', '.join(PERMISSIONS)}."
    USERS[uid] = {"name": name.strip() or "N/A", "role": role,
                  "department": department.strip() or "N/A", "status": "active",
                  "created": datetime.now().strftime("%Y-%m-%d")}
    log("CREATE_USER", uid, f"role={role}, department={USERS[uid]['department']}")
    return True, f"User '{uid}' created with role {role}."


def change_role(uid, new_role):
    if uid not in USERS:
        log("CHANGE_ROLE", uid, "unknown user", "FAILED")
        return False, f"Unknown user '{uid}'."
    if new_role not in PERMISSIONS:
        log("CHANGE_ROLE", uid, f"invalid role '{new_role}'", "FAILED")
        return False, f"Invalid role. Choose from: {', '.join(PERMISSIONS)}."
    if USERS[uid]["status"] == "inactive":
        log("CHANGE_ROLE", uid, "account is deactivated", "FAILED")
        return False, "Cannot change the role of a deactivated account."
    old = USERS[uid]["role"]
    if old == new_role:
        return False, f"User already has role {new_role}."
    USERS[uid]["role"] = new_role
    log("CHANGE_ROLE", uid, f"{old} -> {new_role}")
    return True, f"Role of '{uid}' changed: {old} -> {new_role}."


def effective_permissions(uid):
    """Permissions actually usable now: EMPTY for inactive accounts."""
    user = USERS.get(uid)
    if user is None or user["status"] == "inactive":
        return set()
    return set(PERMISSIONS[user["role"]])


def check_access(uid, permission):
    """Access decision: unknown / deactivated users are always denied."""
    user = USERS.get(uid)
    if user is None:
        return False, "DENIED: unknown user"
    if user["status"] == "inactive":
        return False, "DENIED: account deactivated"
    if permission in PERMISSIONS[user["role"]]:
        return True, "GRANTED"
    return False, f"DENIED: role {user['role']} lacks '{permission}'"


def update_user(uid, department=None, status=None):
    if uid not in USERS:
        log("UPDATE_USER", uid, "unknown user", "FAILED")
        return False, f"Unknown user '{uid}'."
    if USERS[uid]["status"] == "inactive":
        log("UPDATE_USER", uid, "account is deactivated", "FAILED")
        return False, "Deactivated accounts cannot be updated."
    changes = []
    if department:
        changes.append(f"department {USERS[uid]['department']} -> {department}")
        USERS[uid]["department"] = department
    if status:
        if status not in ALLOWED_STATUS:
            log("UPDATE_USER", uid, f"invalid status '{status}'", "FAILED")
            return False, f"Invalid status. Allowed: {', '.join(sorted(ALLOWED_STATUS))}."
        changes.append(f"status {USERS[uid]['status']} -> {status}")
        USERS[uid]["status"] = status
    if not changes:
        return False, "Nothing to update."
    log("UPDATE_USER", uid, "; ".join(changes))
    return True, "Updated: " + "; ".join(changes)


def deactivate_user(uid):
    if uid not in USERS:
        log("DEACTIVATE_USER", uid, "unknown user", "FAILED")
        return False, f"Unknown user '{uid}'."
    if USERS[uid]["status"] == "inactive":
        return False, "Account is already deactivated."
    USERS[uid]["status"] = "inactive"   # role is kept for traceability, access is not
    log("DEACTIVATE_USER", uid, f"role {USERS[uid]['role']} retained, access revoked")
    return True, f"Account '{uid}' deactivated."


# ------------------------------------------------------------------- display
def print_permissions(uid):
    user = USERS.get(uid)
    if user is None:
        print(f"  Unknown user '{uid}'.")
        return
    print(f"  User: {uid} | {user['name']} | role={user['role']} | status={user['status']}")
    print(f"  Role permissions   : {', '.join(sorted(PERMISSIONS[user['role']]))}")
    eff = effective_permissions(uid)
    print(f"  Effective access   : {', '.join(sorted(eff)) if eff else 'NONE (account not active)'}")


def print_audit_log():
    if not AUDIT_LOG:
        print("  (audit log is empty)")
        return
    print(f"  {'#':<3} {'TIME':<19} {'ACTION':<16} {'TARGET':<10} {'RESULT':<8} DETAILS")
    for i, e in enumerate(AUDIT_LOG, 1):
        print(f"  {i:<3} {e['time']:<19} {e['action']:<16} {e['target']:<10} "
              f"{e['result']:<8} {e['details']}")


def say(res):
    print("  " + ("[OK] " if res[0] else "[ERROR] ") + res[1])


# ---------------------------------------------------------------------- menu
MENU = """
===== University IAM =====
1. Create a user
2. Assign or change a role
3. Display user permissions
4. Update user information
5. Deactivate an account
6. Display audit log
0. Exit"""


def ask_role():
    return input(f"  Role ({'/'.join(PERMISSIONS)}): ").strip().title().replace(
        "Administrator", "Administrator")


def main():
    while True:
        print(MENU)
        choice = input("Choice: ").strip()
        if choice == "1":
            say(create_user(input("  User ID: "), input("  Full name: "),
                            ask_role(), input("  Department: ")))
        elif choice == "2":
            say(change_role(input("  User ID: ").strip(), ask_role()))
        elif choice == "3":
            print_permissions(input("  User ID: ").strip())
        elif choice == "4":
            uid = input("  User ID: ").strip()
            say(update_user(uid, input("  New department (blank=keep): ").strip() or None,
                            input("  New status active/on_leave (blank=keep): ").strip() or None))
        elif choice == "5":
            say(deactivate_user(input("  User ID: ").strip()))
        elif choice == "6":
            print_audit_log()
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("  [ERROR] Invalid menu choice. Enter 0-6.")


# ---------------------------------------------------------------------- demo
def demo():
    print("TASK 1 - create four fictitious users")
    for args in [("s_amine", "Amine B.", "Student", "Medicine"),
                 ("s_lina", "Lina K.", "Student", "Big Data"),
                 ("t_hadi", "Dr Hadi F.", "Teacher", "Big Data"),
                 ("a_sara", "Sara M.", "Administrator", "IT Services")]:
        say(create_user(*args))
    say(create_user("s_amine", "Duplicate", "Student", "X"))     # duplicate ID
    say(create_user("x_user", "Bad Role", "Professor", "X"))     # invalid role

    print("\nTASK 2 - permissions of each user")
    for uid in USERS:
        print_permissions(uid)
    print_permissions("ghost")                                   # unknown user

    print("\nTASK 3 - change a role and observe permissions")
    print("  BEFORE:"); print_permissions("s_lina")
    say(change_role("s_lina", "Teacher"))
    print("  AFTER:");  print_permissions("s_lina")
    for perm in ("submit_assignments", "grade_assignments"):
        print(f"  check_access(s_lina, {perm}) -> {check_access('s_lina', perm)[1]}")
    say(change_role("ghost", "Student"))

    print("\nUpdate information (option 4)")
    say(update_user("t_hadi", department="Medicine", status="on_leave"))
    say(update_user("t_hadi", status="deleted"))

    print("\nTASK 4 - deactivate a user and verify access is denied")
    print(f"  Before: check_access(s_amine, borrow_books) -> {check_access('s_amine', 'borrow_books')[1]}")
    say(deactivate_user("s_amine"))
    print_permissions("s_amine")
    print(f"  After : check_access(s_amine, borrow_books) -> {check_access('s_amine', 'borrow_books')[1]}")
    print(f"  Role still stored: {USERS['s_amine']['role']} (but access denied)")
    say(change_role("s_amine", "Teacher"))
    print(f"  Unknown: check_access(ghost, view_courses) -> {check_access('ghost', 'view_courses')[1]}")

    print("\nTASK 5 - audit log")
    print_audit_log()


if __name__ == "__main__":
    demo() if "--demo" in sys.argv else main()
