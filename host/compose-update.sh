#!/bin/bash
# compose-update — safe updater for Docker Compose Manager stacks, with automatic rollback.
# User Scripts → schedule weekly (e.g. 41 4 * * 0). First run: leave DRY_RUN=1 and read the log.
#
#  - pulls new images per stack, recreates only stacks whose images changed
#  - waits HEALTH_WAIT seconds, then requires every container in the stack to be running
#    (and healthy, if it has a healthcheck); otherwise retags the previous images and rolls back
#  - logs to <reports>/updates/ (shown on the dashboard Containers tab)
DRY_RUN=${DRY_RUN:-1}                 # 1 = report only, 0 = apply
EXCLUDE=${EXCLUDE:-""}                # space-separated stack names to skip, e.g. "sunshine plex"
HEALTH_WAIT=${HEALTH_WAIT:-90}
MIN_AGE_HOURS=${MIN_AGE_HOURS:-48}    # only apply images published at least this long ago (skips day-0 regressions)
PROJECTS=/boot/config/plugins/compose.manager/projects
LOG_DIR="${UNRAID_OPS_REPORTS:-/mnt/user/appdata/unraid-ops/reports}/updates"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1

if docker compose version >/dev/null 2>&1; then DC="docker compose"
elif command -v docker-compose >/dev/null; then DC="docker-compose"
else echo "No docker compose found (install Docker Compose Manager)"; exit 1; fi

stack_dir() {  # Compose Manager stores either the files or an 'indirect' pointer
  local p="$PROJECTS/$1"
  if [ -f "$p/indirect" ]; then cat "$p/indirect"; else echo "$p"; fi
}

changed=0; failed=0; pullfail=0
for proj in "$PROJECTS"/*/; do
  name=$(basename "$proj")
  [[ " $EXCLUDE " == *" $name "* ]] && { echo "[$name] excluded"; continue; }
  dir=$(stack_dir "$name")
  file=""
  for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do [ -f "$dir/$f" ] && file="$dir/$f" && break; done
  [ -z "$file" ] && { echo "[$name] no compose file in $dir"; continue; }
  envf=(); [ -f "$dir/.env" ] && envf=(--env-file "$dir/.env")
  C="$DC -p $name -f $file ${envf[*]}"

  # current image IDs per service
  declare -A before=() refs=()
  while read -r svc img ref; do [ -n "$svc" ] && before[$svc]=$img && refs[$svc]=$ref; done < <(
    for cid in $($C ps -q 2>/dev/null); do
      docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.Image}} {{.Config.Image}}' "$cid"
    done)
  [ ${#before[@]} -eq 0 ] && { echo "[$name] not running — skipped"; continue; }

  echo "[$name] pulling…"
  pull_out=$($C pull -q 2>&1); pull_rc=$?
  [ -n "$pull_out" ] && echo "$pull_out" | sed "s/^/[$name]   /"
  if [ $pull_rc -ne 0 ] || echo "$pull_out" | grep -qiE "toomanyrequests|denied|error"; then
    echo "[$name] PULL FAILED (rc=$pull_rc) — status unknown, skipped"; pullfail=$((pullfail+1)); unset before refs; continue
  fi

  # which services now resolve to a different image ID?
  upd=()
  for svc in "${!before[@]}"; do
    ref=${refs[$svc]}
    [[ -z "$ref" || "$ref" == *@sha256:* ]] && continue
    newid=$(docker image inspect --format '{{.Id}}' "$ref" 2>/dev/null)
    if [ -n "$newid" ] && [ "$newid" != "${before[$svc]}" ]; then
      created=$(docker image inspect --format '{{.Created}}' "$ref" | cut -d. -f1)
      age_h=$(( ( $(date +%s) - $(date -d "${created}Z" +%s 2>/dev/null || date +%s) ) / 3600 ))
      if [ "$age_h" -lt "$MIN_AGE_HOURS" ]; then
        echo "[$name] $svc: new image only ${age_h}h old (< ${MIN_AGE_HOURS}h) — deferring"
        continue
      fi
      upd+=("$svc|$ref|${before[$svc]}")
    fi
  done
  [ ${#upd[@]} -eq 0 ] && { echo "[$name] up to date"; continue; }
  printf "[$name] update: %s\n" "${upd[@]%%|*}"
  [ "$DRY_RUN" = "1" ] && continue

  # tag old images so rollback is possible even after the tag moves
  for u in "${upd[@]}"; do IFS='|' read -r svc ref old <<<"$u"; docker tag "$old" "unraid-ops-rollback/$name-$svc:prev"; done
  $C up -d --remove-orphans
  sleep "$HEALTH_WAIT"

  bad=""
  for cid in $($C ps -aq); do
    st=$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$cid")
    case "$st" in running|"running healthy"|"running ") ;; *) bad+=" $(docker inspect --format '{{.Name}}' "$cid"):$st";; esac
  done
  if [ -n "$bad" ]; then
    echo "[$name] FAILED after update:$bad — rolling back"
    for u in "${upd[@]}"; do IFS='|' read -r svc ref old <<<"$u"; docker tag "unraid-ops-rollback/$name-$svc:prev" "$ref"; done
    $C up -d --force-recreate
    failed=$((failed+1))
    /usr/local/emhttp/webGui/scripts/notify -e "compose-update" -s "Rollback: $name" -d "Unhealthy after update:$bad" -i alert
  else
    echo "[$name] updated OK"
    changed=$((changed+1))
  fi
  unset before refs
done

[ "$DRY_RUN" = "0" ] && docker image prune -f --filter "until=168h" >/dev/null
echo "done: updated=$changed rolled_back=$failed pull_failed=$pullfail dry_run=$DRY_RUN log=$LOG"
ls -1t "$LOG_DIR"/*.log | tail -n +40 | xargs -r rm -f
