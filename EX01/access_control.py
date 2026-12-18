"""
Exercise 01 - Access Control Models (educational simulation)
Part A: DAC   Part B: RBAC   Part C: MAC + ABAC and RBAC-vs-ABAC comparison
"""
from datetime import time


def show(label, decision):
    ok, why = decision
    print(f"  [{'GRANTED' if ok else 'DENIED '}] {label:<52} {why}")


# =============================================================== PART A - DAC
DAC_USERS = {"Alice", "Bob", "Charlie"}
DAC_RESOURCES = {"grades.txt": {"owner": "Alice", "acl": {"Alice": {"read", "write"}}}}


def grant_access(owner, resource, user, permission):
    """Only the OWNER of the resource may grant read/write to another user."""
    res = DAC_RESOURCES.get(resource)
    if res is None:
        return False, "unknown resource"
    if owner != res["owner"]:
        return False, f"{owner} is not the owner of {resource}"
    if user not in DAC_USERS:
        return False, f"unknown user {user}"
    if permission not in {"read", "write"}:
        return False, "permission must be 'read' or 'write'"
    res["acl"].setdefault(user, set()).add(permission)
    return True, f"{owner} granted '{permission}' on {resource} to {user}"


def check_dac_access(user, resource, permission):
    res = DAC_RESOURCES.get(resource)
    if res is None:
        return False, "unknown resource"
    if permission in res["acl"].get(user, set()):
        return True, "listed in the resource ACL"
    return False, "no ACL entry for this permission"


def part_a():
    print("=" * 78, "\nPART A - DAC\n" + "=" * 78)
    print("Owner of grades.txt: Alice | users: Alice, Bob, Charlie")
    show("Bob read grades.txt (before grant)", check_dac_access("Bob", "grades.txt", "read"))
    show("Alice read grades.txt (owner)", check_dac_access("Alice", "grades.txt", "read"))
    show("Bob tries to grant read to Charlie", grant_access("Bob", "grades.txt", "Charlie", "read"))
    show("Alice grants read to Bob", grant_access("Alice", "grades.txt", "Bob", "read"))
    show("Bob read grades.txt (after grant)", check_dac_access("Bob", "grades.txt", "read"))
    show("Bob write grades.txt (never granted)", check_dac_access("Bob", "grades.txt", "write"))
    show("Alice grants write to Charlie", grant_access("Alice", "grades.txt", "Charlie", "write"))
    show("Charlie write grades.txt", check_dac_access("Charlie", "grades.txt", "write"))
    show("Charlie read grades.txt", check_dac_access("Charlie", "grades.txt", "read"))


# ============================================================== PART B - RBAC
ROLE_PERMISSIONS = {
    "Student": {"view_courses", "submit_assignment", "view_grades"},  # view_grades = own grades
    "Teacher": {"view_courses", "view_grades", "edit_grades", "access_exam"},
    "Administrator": {"view_courses", "manage_users"},
}
USERS = {  # attributes used by RBAC, MAC and ABAC
    "Alice":   {"role": "Teacher",       "department": "Computer Science", "clearance": "Confidential"},
    "Bob":     {"role": "Student",       "department": "Computer Science", "clearance": "Public"},
    "Charlie": {"role": "Teacher",       "department": "Mathematics",      "clearance": "Confidential"},
    "Dana":    {"role": "Administrator", "department": "IT Services",      "clearance": "Restricted"},
}


def check_rbac_access(user, permission):
    u = USERS.get(user)
    if u is None:
        return False, "unknown user"
    if permission in ROLE_PERMISSIONS[u["role"]]:
        return True, f"role {u['role']} has '{permission}'"
    return False, f"role {u['role']} lacks '{permission}'"


def part_b():
    print("\n" + "=" * 78, "\nPART B - RBAC\n" + "=" * 78)
    for role, perms in ROLE_PERMISSIONS.items():
        print(f"  {role:<14}: {', '.join(sorted(perms))}")
    print("  Users:", {u: v["role"] for u, v in USERS.items()})
    print()
    show("Student (Bob) edit_grades", check_rbac_access("Bob", "edit_grades"))
    show("Teacher (Alice) view_grades", check_rbac_access("Alice", "view_grades"))
    show("Teacher (Alice) manage_users", check_rbac_access("Alice", "manage_users"))
    show("Administrator (Dana) manage_users", check_rbac_access("Dana", "manage_users"))
    show("Unknown user (Eve) view_courses", check_rbac_access("Eve", "view_courses"))


# =========================================================== PART C - MAC, ABAC
LEVELS = {"Public": 0, "Confidential": 1, "Restricted": 2}
RESOURCE_LABELS = {"course_materials": "Public", "student_grades": "Confidential",
                   "admin_records": "Restricted", "exam_paper": "Restricted"}


def check_mac_access(user, resource):
    """Simple 'no read up': clearance level >= classification level."""
    u, label = USERS.get(user), RESOURCE_LABELS.get(resource)
    if u is None or label is None:
        return False, "unknown user or resource"
    if LEVELS[u["clearance"]] >= LEVELS[label]:
        return True, f"clearance {u['clearance']} >= label {label}"
    return False, f"clearance {u['clearance']} < label {label}"


WINDOW = (time(8, 0), time(18, 0))  # permitted access window for examination documents


def check_abac_exam_access(user, at):
    """Policy: ONLY a Teacher of the Computer Science department, inside the time window."""
    u = USERS.get(user)
    if u is None:
        return False, "unknown user"
    if u["role"] != "Teacher":
        return False, f"role is {u['role']}, not Teacher"
    if u["department"] != "Computer Science":
        return False, f"department is {u['department']}"
    if not (WINDOW[0] <= at <= WINDOW[1]):
        return False, f"{at.strftime('%H:%M')} is outside {WINDOW[0].strftime('%H:%M')}-{WINDOW[1].strftime('%H:%M')}"
    return True, "teacher + Computer Science + inside time window"


def part_c():
    print("\n" + "=" * 78, "\nPART C - MAC\n" + "=" * 78)
    print("  Labels   :", RESOURCE_LABELS)
    print("  Clearance:", {u: v["clearance"] for u, v in USERS.items()})
    print()
    for user, res in [("Bob", "course_materials"), ("Bob", "student_grades"),
                      ("Alice", "student_grades"), ("Alice", "exam_paper"),
                      ("Dana", "admin_records")]:
        show(f"{user} -> {res}", check_mac_access(user, res))

    print("\n" + "=" * 78, "\nPART C - ABAC (exam paper) and RBAC vs ABAC\n" + "=" * 78)
    print(f"  Policy: Teacher AND Computer Science AND {WINDOW[0]:%H:%M}-{WINDOW[1]:%H:%M}\n")
    cases = [("Alice", time(10, 0)), ("Charlie", time(10, 0)),
             ("Alice", time(22, 30)), ("Bob", time(10, 0)), ("Dana", time(10, 0))]
    print(f"  {'Case':<28}{'RBAC':<10}{'ABAC':<10}Explanation of the difference")
    for user, at in cases:
        r = check_rbac_access(user, "access_exam")[0]
        a, why = check_abac_exam_access(user, at)
        label = f"{user} ({USERS[user]['role']}, {USERS[user]['department'][:4]}.) {at:%H:%M}"
        print(f"  {label:<28}{'GRANT' if r else 'DENY':<10}{'GRANT' if a else 'DENY':<10}"
              f"{'same' if r == a else 'DIFFERENT'} - ABAC: {why}")


if __name__ == "__main__":
    part_a(); part_b(); part_c()
