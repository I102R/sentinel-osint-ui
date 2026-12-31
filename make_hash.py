"""Turn a USER_ setting into one that stores a password hash. Run it yourself in a terminal:

    python make_hash.py

Nothing is typed on the command line, so nothing lands in your command history. The password and the setting
are read from hidden prompts (not shown on screen). The finished value, hash:role:Display Name, is copied to the
clipboard; this script never prints the password or the hash. It does not send anything anywhere or write a file.
Paste the value into the USER_<name> setting in Render, then press Enter here to clear the clipboard.
"""
import getpass
import subprocess
import sys

import passwords

ROLES = passwords.ROLES


def copy_to_clipboard(text):
    """Windows clipboard through the built-in clip program. Returns True when it worked."""
    try:
        r = subprocess.run(["clip"], input=text.encode("utf-16le"), capture_output=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def clear_clipboard():
    try:
        subprocess.run(["clip"], input=" ".encode("utf-16le"), capture_output=True, timeout=15)
    except Exception:
        pass


def build_value(prompt_secret=None, prompt=None):
    """Ask the questions and return (value, role, name), or raise SystemExit with a plain message.
    The returned value is hash:role:Display Name."""
    prompt_secret = prompt_secret or getpass.getpass
    prompt = prompt or input
    pasted = prompt_secret("Paste the current USER_ value (password:role:Display Name), hidden.\n"
                           "Or press Enter to type a new password instead: ")
    if pasted.strip():
        parts = pasted.strip().rsplit(":", 2)
        if len(parts) != 3 or not parts[0]:
            raise SystemExit("That does not look like password:role:Display Name. Nothing was changed.")
        password, role, name = parts[0], parts[1], parts[2].strip()   # role kept exactly as pasted: what the account can do must not change
        if passwords.classify(password) != passwords.PLAIN:
            raise SystemExit("That value already holds a hash (or something shaped like one). Nothing was changed.")
    else:
        password = prompt_secret("New password (hidden): ")
        if not password or prompt_secret("Type it again (hidden): ") != password:
            raise SystemExit("The two entries did not match, or were empty. Nothing was changed.")
        if passwords.classify(password) != passwords.PLAIN:
            raise SystemExit("That password starts like a hash prefix; pick another. Nothing was changed.")
        role = prompt("Role (" + ", ".join(ROLES) + "): ").strip().lower()
        name = prompt("Display name: ").strip()
    if role.strip().lower() not in ROLES:
        raise SystemExit("The role must be one of: " + ", ".join(ROLES) + ". Nothing was changed.")
    if not name or ":" in name:
        raise SystemExit("The display name must not be empty or contain a colon. Nothing was changed.")
    hashed = passwords.make_hash(password)
    if not passwords.check_hashed(password, hashed):      # prove it works before it is copied
        raise SystemExit("The new hash did not verify. Nothing was copied.")
    return f"{hashed}:{role}:{name}", role, name


def main():
    value, role, name = build_value()
    if not copy_to_clipboard(value):
        raise SystemExit("Could not reach the clipboard, so nothing was copied or shown.")
    print(f"Copied for {name} ({role}): a scrypt hash, {len(value)} characters. Nothing was printed or saved.")
    print("Paste it into the USER_ setting in Render, then press Enter here to clear the clipboard.")
    try:
        input()
    except EOFError:
        pass
    clear_clipboard()
    print("Clipboard cleared.")


if __name__ == "__main__":
    sys.exit(main())
