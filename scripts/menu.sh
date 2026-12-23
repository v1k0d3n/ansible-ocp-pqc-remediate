#!/usr/bin/env bash
# Interactive menu for the just recipes. Works with bash 3.2 and later.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

bold=$(tput bold 2>/dev/null || true); dim=$(tput dim 2>/dev/null || true); off=$(tput sgr0 2>/dev/null || true)

status_line() {
  local venv="not set up" login="not logged in" latest="none"
  [[ -x .venv/bin/ansible-playbook ]] && venv="ready"
  if command -v oc >/dev/null && u=$(oc whoami 2>/dev/null); then login="$u @ $(oc whoami --show-server 2>/dev/null | sed -E 's#^https?://##')"; fi
  [[ -d backups ]] && latest=$(find backups -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2>/dev/null | sort | tail -1)
  printf '%s.venv:%s %s   %scluster:%s %s   %slast backup:%s %s\n' "$dim" "$off" "$venv" "$dim" "$off" "$login" "$dim" "$off" "${latest:-none}"
}

# key|recipe|label   (section headers start with #)
ITEMS='#Start here
1|setup|Set up .venv and dependencies (safe to re-run)
2|doctor|Check workstation, login and cluster
#Cluster access
3|access|Check the permissions the etcd backup needs (read-only)
#etcd backup
4|etcd-backup-plan|Show what the backup would do (read-only)
5|etcd-backup|Take a backup and copy it off the node (asks first)
6|backups|List local backups
7|verify-backup|Check the newest backup against its checksums
#TLS 1.3
8|tls-preflight|Check whether each TLS 1.3 step can run (changes nothing)
9|tls-@-dry-run|Show what one step would change (dry run, changes nothing)
10|tls-@-apply|Apply one step (asks first, backs up, waits, verifies)
11|tls-@-verify|Test TLS handshakes on one step (changes nothing)
12|tls-@-rollback|Undo one step from its backup (asks first)
13|tls-verify|Test TLS handshakes on every step (changes nothing)
14|ssh-verify|Check SSH to the control-plane nodes (break-glass access)
#Develop
15|check|Run the fast CI checks (tests, lint, public-safety)'

while true; do
  echo
  echo "${bold}OpenShift PQC remediation${off}"
  status_line
  echo "$ITEMS" | while IFS='|' read -r key recipe label; do
    if [[ $key == \#* ]]; then printf '\n %s%s%s\n' "$bold" "${key#\#}" "$off"; else printf '  %3s) %s\n' "$key" "$label"; fi
  done
  printf '\n    l) login to a cluster   q) quit\n'
  printf '\nChoose: '
  read -r choice || exit 0
  case "$choice" in
    q|Q|"") exit 0 ;;
    l|L)
      printf 'API URL (https://api.<cluster>:6443): '; read -r server
      [[ -n $server ]] && just login "$server" ;;
    *)
      recipe=$(echo "$ITEMS" | awk -F'|' -v k="$choice" '$1 == k {print $2}')
      if [[ -z $recipe ]]; then echo "No option $choice"; continue; fi
      # tls-@-apply: ask which step, then put its name in place of the @.
      if [[ $recipe == *@* ]]; then
        printf 'Step (1 ingress, 2 kubelet-worker, 3 kubelet-master, 4 api): '; read -r step
        case "$step" in
          1|ingress) name=ingress ;;
          2|kubelet-worker) name=kubelet-worker ;;
          3|kubelet-master) name=kubelet-master ;;
          4|api) name=api ;;
          *) echo "No step $step"; continue ;;
        esac
        recipe="${recipe%%@*}${name}${recipe#*@}"
      fi
      echo "${dim}\$ just $recipe${off}"
      just "$recipe"
      printf '\n%sPress Enter for the menu%s' "$dim" "$off"; read -r _ ;;
  esac
done
