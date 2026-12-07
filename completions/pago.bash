# Bash completions for pago, a command-line password manager.
#
# License: MIT.
# See the file `LICENSE`.

# Command aliases and options.
_pago_main_commands="add clip copy delete edit find generate git init log migrate pick rekey rename rewrap show version"
_pago_global_options="-a --agent --confirm --no-confirm -d --dir -e --expire --git --no-git --git-email --git-name --memlock --no-memlock --passphrase-fd -s --socket -v --verbose -V --version"

# Options for each subcommand. This is a case statement rather than an
# associative array (`declare -A`) so the completions also work on Bash 3.2,
# which macOS ships and which predates both associative arrays and globstar.
_pago_subcommand_options() {
    case "$1" in
    add) echo "-l --length -p --pattern -f --force -i --input -m --multiline -r --random -t --trim" ;;
    clip) echo "-c --command -k --key -p --pick --raw -t --timeout" ;;
    copy) echo "-f --force" ;;
    delete) echo "-f --force -p --pick" ;;
    edit) echo "-f --force --mouse --no-mouse -p --pick --save --no-save" ;;
    find) echo "-j --json" ;;
    generate) echo "-l --length -p --pattern" ;;
    git) echo "--git-command" ;;
    log) echo "-n --max-count" ;;
    migrate) echo "-f --force" ;;
    pick) echo "-j --json -k --key --raw" ;;
    show) echo "-j --json -k --key -K --keys -p --pick --raw" ;;
    *) echo "" ;;
    esac
}

# Fetch entries dynamically from the store. `find` is used instead of a
# `**` glob because globstar is a Bash 4 feature that macOS's Bash 3.2 lacks.
_pago_find_entries() {
    local dir=${PAGO_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pago}
    local store=$dir/store
    [[ -d $store ]] || return

    local file entry
    while IFS= read -r file; do
        entry=${file#"$store"/}
        printf '%s\n' "${entry%.age}"
    done < <(find "$store" -name '*.age' -type f 2>/dev/null)
}

# Complete global options.
_pago_complete_global_options() {
    COMPREPLY=($(compgen -W "$_pago_global_options" -- "$cur"))
}

# Complete options for a given subcommand.
_pago_complete_subcommand_options() {
    local options
    options=$(_pago_subcommand_options "$1")
    COMPREPLY=($(compgen -W "$options" -- "$cur"))

    # Add dynamic completions (entries) if not starting with a dash.
    if [[ $cur != -* ]]; then
        COMPREPLY+=($(compgen -W "$(_pago_find_entries)" -- "$cur"))
    fi
}

_pago_complete() {
    local cur cword subcommand
    _init_completion || return

    cur="${COMP_WORDS[COMP_CWORD]}"
    cword=$COMP_CWORD
    subcommand="${COMP_WORDS[1]}"

    if [[ $cword -eq 1 ]]; then
        # Complete the main subcommands in the first position.
        COMPREPLY=($(compgen -W "$_pago_main_commands $_pago_global_options" -- "$cur"))
    else
        # Complete subcommands or global options.
        case "$subcommand" in
        a | add | c | clip | cp | copy | duplicate | d | del | delete | rm | e | edit | f | find | g | gen | generate | git | log | migrate | p | pick | r | rename | mv | s | show)
            _pago_complete_subcommand_options "$subcommand"
            ;;
        *)
            # Fallback to global options when there is no valid subcommand.
            _pago_complete_global_options
            ;;
        esac
    fi
}

complete -F _pago_complete pago