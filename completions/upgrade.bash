# bash completion for upgrade / up

_upgrade_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [[ "$cur" == -* ]]; then
    COMPREPLY=($(compgen -W "-c --check -y --yes -r --reboot --reboot=ask --reboot=auto --reboot=recommended --reboot=soft --reboot=schedule --reboot=+5 --reboot=never --no-reboot --reboot-delay= --cancel-reboot --firmware --no-firmware --refresh-mirrors --restart-services --no-restart-services --no-aur --no-flatpak --no-snap --no-orphans --no-clean --no-snapshot --no-mirrors --no-notify --color=auto --color=always --color=never -v --version -h --help" -- "$cur"))
  fi
}

complete -F _upgrade_completions upgrade up
