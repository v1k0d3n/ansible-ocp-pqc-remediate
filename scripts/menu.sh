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

# The typical order of work. Also printed by `just workflow`.
workflow() {
  cat <<'TEXT'
Typical workflow. Each command shows its plan. No lasting change without asking.

  1. just setup                    install everything into .venv
  2. just login <api-url>          log in (the changes need cluster-admin)
  3. just access                   permissions for the etcd backup
     just access-tls               permissions for the TLS 1.3 steps
  4. just etcd-backup              back up first
  5. just tls-preflight            which steps can run, and why not
  6. just ssh-verify               the way back in if the API stops answering (Step 4 needs it)
  7. One step at a time, in this order: ingress, kubelet-worker, kubelet-master, api
       just tls-<step>-dry-run     shows the change, changes nothing
       just tls-<step>-apply       backs up, applies, waits, verifies
       just tls-<step>-verify      tests real TLS handshakes
  8. just tls-verify               every step at once

  Undo, in reverse order:          just tls-<step>-rollback
  API unreachable after Step 4:    docs/BREAK-GLASS.md

  Audit before and after with ansible-ocp-pqc-compliance: just audit, then just compare.
TEXT
}
if [[ ${1:-} == --workflow ]]; then workflow; exit 0; fi

# key|recipe|label   (section headers start with #). In the order of the workflow.
ITEMS='#Start here
1|setup|Set up .venv and dependencies (safe to re-run)
2|doctor|Check workstation, login and cluster
#Before you change anything
3|access|Check the permissions the etcd backup needs (read-only)
4|access-tls|Check the permissions the TLS 1.3 steps need (read-only)
5|etcd-backup-plan|Show what the etcd backup would do (read-only)
6|etcd-backup|Take an etcd backup and copy it off the node (asks first)
7|verify-backup|Check the newest backup against its checksums
8|tls-preflight|Check whether each TLS 1.3 step can run (changes nothing)
9|ssh-verify|Check SSH to the control-plane nodes (break-glass access, Step 4 needs it)
10|tls-api-break-glass|Print the break-glass restore for Step 4 (keep it off the cluster)
#TLS 1.3, one step at a time: ingress, kubelet-worker, kubelet-master, api
11|tls-@-dry-run|Show what one step would change (dry run, changes nothing)
12|tls-@-apply|Apply one step (asks first, backs up, waits, verifies)
13|tls-@-verify|Test TLS handshakes on one step (changes nothing)
#Check and undo
14|tls-verify|Test TLS handshakes on every step (changes nothing)
15|tls-@-rollback|Undo one step from its backup (asks first)
16|backups|List local etcd backups
17|tls-backup-list|List the states saved by the apply commands
#Develop
18|check|Run the fast CI checks (tests, lint, public-safety, companion)'

while true; do
  echo
  echo "${bold}OpenShift PQC remediation${off}"
  status_line
  echo "$ITEMS" | while IFS='|' read -r key recipe label; do
    if [[ $key == \#* ]]; then printf '\n %s%s%s\n' "$bold" "${key#\#}" "$off"; else printf '  %3s) %s\n' "$key" "$label"; fi
  done
  printf '\n    w) typical workflow   l) login to a cluster   q) quit\n'
  printf '\nChoose: '
  read -r choice || exit 0
  case "$choice" in
    q|Q|"") exit 0 ;;
    w|W)
      echo; workflow
      printf '\n%sPress Enter for the menu%s' "$dim" "$off"; read -r _ ;;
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
