#!/usr/bin/env sh
# Investigate every incident bundle: sh run_all.sh [folder] [--no-model] [--copy-to DIR]
# Checks Python, makes .venv, installs requirements.txt, then runs run_all.py. Nothing else is changed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
check='import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'

python=""
for name in python3 python; do
    if command -v "$name" >/dev/null 2>&1 && "$name" -c "$check" >/dev/null 2>&1; then
        python=$name
        break
    fi
done
[ -n "$python" ] || { echo "Python 3.11 or newer is needed; none was found." >&2; exit 1; }

venv="$here/.venv"
if [ ! -f "$venv/pyvenv.cfg" ]; then
    echo "Creating .venv"
    "$python" -m venv "$venv" || { echo "Could not create the virtual environment." >&2; exit 1; }
fi
py="$venv/bin/python"
[ -x "$py" ] || py="$venv/Scripts/python.exe"  # Git Bash on Windows
"$py" -c "$check" || { echo "The Python in .venv is older than 3.11; delete .venv and run again." >&2; exit 1; }

echo "Installing requirements.txt"
"$py" -m pip install --quiet --disable-pip-version-check -r "$here/requirements.txt" \
    || { echo "Could not install requirements.txt." >&2; exit 1; }

exec "$py" -B "$here/run_all.py" "$@"
