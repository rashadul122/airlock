#!/bin/sh
# airlock installer - stdlib only, no dependencies to resolve.
#   curl -fsSL https://raw.githubusercontent.com/rashadul122/airlock/main/install.sh | sh
set -e

REPO="${AIRLOCK_REPO:-https://github.com/rashadul122/airlock}"
# Source lives beside the state, in the location the platform documents for
# application data - not in a hidden dotfile directory nobody chose.
if [ -n "$AIRLOCK_SRC" ]; then DEST="$AIRLOCK_SRC"
elif [ "$(uname -s)" = "Darwin" ]; then DEST="$HOME/Library/Application Support/airlock/src"
else DEST="${XDG_STATE_HOME:-$HOME/.local/state}/airlock/src"; fi
BIN="${AIRLOCK_BIN:-$HOME/.local/bin}"

command -v python3 >/dev/null 2>&1 || { echo "airlock needs python3"; exit 1; }
PYV=$(python3 -c 'import sys;print("%d%d"%sys.version_info[:2])')
[ "$PYV" -ge 39 ] || { echo "airlock needs Python 3.9+ (found $PYV)"; exit 1; }

echo "-> fetching airlock"
if [ -d "$DEST/.git" ]; then git -C "$DEST" pull --quiet
else git clone --quiet --depth 1 "$REPO" "$DEST"; fi

mkdir -p "$BIN"
cat > "$BIN/airlock" <<EOF
#!/bin/sh
exec python3 "$DEST/airlock/cli.py" "\$@"
EOF
chmod +x "$BIN/airlock"

echo "-> verifying"
python3 "$DEST/airlock/cli.py" --help >/dev/null

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "   note: add $BIN to your PATH" ;;
esac

echo
echo "installed to $DEST"
echo
echo "installed. start with:"
echo "   airlock init       assess everything, write the report, offer protection"
echo "   airlock where      where airlock keeps its files"
echo
echo "after that, just run 'airlock' for the menu."
