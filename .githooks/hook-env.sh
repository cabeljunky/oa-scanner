# Sourced by the git hooks in this folder (not a hook itself).
#
# IDEs and other GUI apps (GoLand, VS Code, GitHub Desktop) run git hooks with
# a minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin) on macOS, without the folders
# a login shell adds. Then go, docker or make are "not found" and the hook
# fails, while the same push works in a terminal. Add the usual install
# locations, then check that every tool the hooks need is there.

for dir in \
	/opt/homebrew/bin \
	/opt/homebrew/opt/go/libexec/bin \
	/usr/local/bin \
	/usr/local/go/bin \
	/home/linuxbrew/.linuxbrew/bin \
	"${HOME:-}/go/bin" \
	"${HOME:-}/.docker/bin" \
	/Applications/Docker.app/Contents/Resources/bin \
	"${HOME:-}/.rd/bin" \
	"${HOME:-}/.local/bin"; do
	case ":$PATH:" in
	*":$dir:"*) ;;
	*) [ -d "$dir" ] && PATH="$PATH:$dir" ;;
	esac
done
export PATH

# require <hook> <tool>...: fail with one clear message listing missing tools.
require() {
	_hook=$1
	shift
	_missing=""
	for _tool in "$@"; do
		command -v "$_tool" >/dev/null 2>&1 || _missing="$_missing $_tool"
	done
	if [ -n "$_missing" ]; then
		echo "$_hook: not found on PATH:$_missing" >&2
		echo "$_hook: PATH=$PATH" >&2
		echo "$_hook: add the tool's folder to .githooks/hook-env.sh, or skip the hook with --no-verify" >&2
		exit 1
	fi
}
