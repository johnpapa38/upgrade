# fish completion for paczen / up

for cmd in paczen up
  complete -c $cmd -f
  complete -c $cmd -s c -l check -d 'Read-only preview of pending updates and system health'
  complete -c $cmd -s y -l yes -d 'Skip interactive confirmation prompts'
  complete -c $cmd -s r -l reboot -d 'Control post-upgrade reboot (ask|auto|recommended|soft|schedule|+MIN|never)'
  complete -c $cmd -l no-reboot -d 'Never prompt or reboot after upgrade'
  complete -c $cmd -l reboot-delay -d 'Countdown seconds before auto-reboot'
  complete -c $cmd -l cancel-reboot -d 'Cancel a previously scheduled reboot'
  complete -c $cmd -l self-update -d 'Update paczen itself from latest GitHub release'
  complete -c $cmd -l no-self-update -d 'Skip automatic self-update on source installs'
  complete -c $cmd -l firmware -d 'Refresh and apply LVFS firmware updates on AC power'
  complete -c $cmd -l no-firmware -d 'Skip LVFS firmware updates'
  complete -c $cmd -l refresh-mirrors -d 'Force mirrorlist refresh via reflector'
  complete -c $cmd -l restart-services -d 'Auto-restart safe stale services'
  complete -c $cmd -l no-restart-services -d 'Do not auto-restart stale services'
  complete -c $cmd -l no-aur -d 'Skip AUR helper and upgrade official repos only'
  complete -c $cmd -l no-flatpak -d 'Skip Flatpak updates and cleanup'
  complete -c $cmd -l no-snap -d 'Skip Snap refresh'
  complete -c $cmd -l no-orphans -d 'Skip orphaned dependency removal'
  complete -c $cmd -l no-clean -d 'Skip cache and journal cleanup'
  complete -c $cmd -l no-snapshot -d 'Skip pre-upgrade snapshot'
  complete -c $cmd -l no-mirrors -d 'Skip automatic mirror refresh'
  complete -c $cmd -l no-notify -d 'Disable desktop completion notification'
  complete -c $cmd -l color -xa 'auto always never' -d 'Color output mode'
  complete -c $cmd -s v -l version -d 'Show version'
  complete -c $cmd -s h -l help -d 'Show help'
end
