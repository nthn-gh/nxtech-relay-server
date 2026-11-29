#!/bin/bash

# Load ADMIN_TOKEN from systemd service environment
ADMIN_TOKEN=$(sudo grep -E '^ADMIN_TOKEN=' /etc/nxtech-relay/relay.env | cut -d'=' -f2-)
BASE_URL="http://localhost:3001"

show_help() {
  echo ""
  echo "NXTech Relay — Subscriber Manager"
  echo "----------------------------------"
  echo "  nxtech list              List all subscribers"
  echo "  nxtech add               Add a new client (interactive)"
  echo "  nxtech off <machineId>   Deactivate a client (kill switch)"
  echo "  nxtech on  <machineId>   Reactivate a client"
  echo "  nxtech remove <machineId> Remove a client permanently"
  echo "  nxtech status            Show relay server status"
  echo "  nxtech off <machineId> <feature|all>   Deactivate a client's feature(s)"
  echo "  nxtech on  <machineId> <feature|all>   Reactivate a client's feature(s)"
  echo "  (feature = remote_access | mobile_data | all)"
  echo ""
  echo "  nxtech lan list                              LAN status of every subscriber"
  echo "  nxtech lan on  <machineId> <YYYY-MM-DD> [cap] Turn LAN on until the end of that day (Manila); cap 1-5"
  echo "  nxtech lan off <machineId>                   Turn LAN off (ends at the end of today, Manila)"
  echo "  nxtech lan log <machineId>                   Last 50 LAN renewal check-ins"
  echo ""
}

lan_print_result() {
  # $1 = JSON response, $2 = success message
  echo "$1" | node -e "
    let d; try { d = JSON.parse(require('fs').readFileSync('/dev/stdin','utf8')); } catch (e) { console.log('✗ Failed: unreadable response'); process.exit(1); }
    if (!d.ok) { console.log('✗ Failed: ' + (d.error || 'unknown error')); process.exit(1); }
    const l = d.lan;
    console.log('✓ ' + process.argv[1] + ' | state=' + d.state + ' | until=' + (l.active_until||'-') +
      ' | off_since=' + (l.off_since||'-') + ' | cap=' + l.device_cap);
  " "$2"
}

case "$1" in

  list)
    echo ""
    echo "=== Subscribers ==="
    curl -s "$BASE_URL/subscribers" \
      -H "Authorization: Bearer $ADMIN_TOKEN" | \
      node -e "
        const d = JSON.parse(require('fs').readFileSync('/dev/stdin','utf8'));
        if (!d.subscribers.length) { console.log('  (none)'); process.exit(); }
        d.subscribers.forEach(s => {
          const ra = s.features && s.features.remote_access;
          const md = s.features && s.features.mobile_data;
          const anyOn = ra || md;
          const status = anyOn ? '✓ ACTIVE  ' : '✗ INACTIVE';
          const detail = 'remote:' + (ra ? 'on ' : 'off') + ' mobile:' + (md ? 'on ' : 'off');
          console.log(status + ' | ' + s.machineId + ' | ' + s.label + ' | ' + detail + ' | ' + (s.notes||''));
        });
      "
    echo ""
    ;;

  add)
    echo ""
    read -p "Host Machine ID:  " MACHINE_ID
    read -p "Shop Name:        " LABEL
    read -p "Notes (optional): " NOTES
    if [ -z "$MACHINE_ID" ] || [ -z "$LABEL" ]; then
      echo "✗ Machine ID and Shop Name are required."
      exit 1
    fi
    RESULT=$(curl -s -X POST "$BASE_URL/subscribers" \
      -H "Authorization: Bearer $ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{\"machineId\":\"$MACHINE_ID\",\"label\":\"$LABEL\",\"active\":true,\"notes\":\"$NOTES\"}")
    echo "$RESULT" | grep -q '"ok":true' && \
      echo "✓ Added: $LABEL ($MACHINE_ID) — ACTIVE" || \
      echo "✗ Failed: $RESULT"
    echo ""
    ;;

  off)
    if [ -z "$2" ] || [ -z "$3" ]; then
      echo "Usage: nxtech off <machineId> <remote_access|mobile_data|all>"
      exit 1
    fi
    FEATURES=("$3")
    if [ "$3" == "all" ]; then FEATURES=("remote_access" "mobile_data"); fi
    for F in "${FEATURES[@]}"; do
      RESULT=$(curl -s -X PATCH "$BASE_URL/subscribers/$2" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"feature\":\"$F\",\"active\":false}")
      echo "$RESULT" | grep -q '"ok":true' && \
        echo "✓ Deactivated $F for: $2" || \
        echo "✗ Failed ($F): $RESULT"
    done
    ;;

  on)
    if [ -z "$2" ] || [ -z "$3" ]; then
      echo "Usage: nxtech on <machineId> <remote_access|mobile_data|all>"
      exit 1
    fi
    FEATURES=("$3")
    if [ "$3" == "all" ]; then FEATURES=("remote_access" "mobile_data"); fi
    for F in "${FEATURES[@]}"; do
      RESULT=$(curl -s -X PATCH "$BASE_URL/subscribers/$2" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"feature\":\"$F\",\"active\":true}")
      echo "$RESULT" | grep -q '"ok":true' && \
        echo "✓ Reactivated $F for: $2" || \
        echo "✗ Failed ($F): $RESULT"
    done
    ;;

  remove)
    if [ -z "$2" ]; then echo "Usage: nxtech remove <machineId>"; exit 1; fi
    read -p "Are you sure you want to REMOVE $2? (yes/no): " CONFIRM
    if [ "$CONFIRM" != "yes" ]; then echo "Cancelled."; exit 0; fi
    RESULT=$(curl -s -X DELETE "$BASE_URL/subscribers/$2" \
      -H "Authorization: Bearer $ADMIN_TOKEN")
    echo "$RESULT" | grep -q '"ok":true' && \
      echo "✓ Removed: $2" || \
      echo "✗ Failed: $RESULT"
    ;;

  status)
    echo ""
    echo "=== Relay Server Status ==="
    systemctl status nxtech-relay.service --no-pager | head -20
    echo ""
    echo "=== Health Check ==="
    curl -s "$BASE_URL/../health" 2>/dev/null || \
    curl -s "http://localhost:8787/health"
    echo ""
    ;;

  lan)
    case "$2" in
      list)
        echo ""
        echo "=== LAN ==="
        curl -s "$BASE_URL/lan" \
          -H "Authorization: Bearer $ADMIN_TOKEN" | \
          node -e "
            const d = JSON.parse(require('fs').readFileSync('/dev/stdin','utf8'));
            if (!d.lan) { console.log('  ✗ ' + (d.error || 'request failed')); process.exit(1); }
            if (!d.lan.length) { console.log('  (none)'); process.exit(); }
            d.lan.forEach(s => {
              console.log(String(s.state).padEnd(11) + ' | ' + s.machineId + ' | ' + (s.label||'') +
                ' | until=' + (s.active_until||'-') + ' | off_since=' + (s.off_since||'-') +
                ' | cap=' + (s.device_cap==null?'-':s.device_cap) + ' | last check-in=' + (s.last_checkin_at||'never') +
                (s.note ? ' | ' + s.note : ''));
            });
          "
        echo ""
        ;;

      on)
        if [ -z "$3" ] || [ -z "$4" ]; then
          echo "Usage: nxtech lan on <machineId> <YYYY-MM-DD> [cap 1-5]"
          exit 1
        fi
        if ! [[ "$3" =~ ^[0-9A-Fa-f]{16}$ ]]; then echo "✗ machineId must be 16 hex characters."; exit 1; fi
        if ! [[ "$4" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then echo "✗ Date must be YYYY-MM-DD."; exit 1; fi
        BODY="{\"enabled\":true,\"active_until\":\"$4\""
        if [ -n "$5" ]; then
          if ! [[ "$5" =~ ^[1-5]$ ]]; then echo "✗ cap must be 1-5."; exit 1; fi
          BODY="$BODY,\"device_cap\":$5"
        fi
        BODY="$BODY}"
        RESULT=$(curl -s -X PATCH "$BASE_URL/subscribers/$3/lan" \
          -H "Authorization: Bearer $ADMIN_TOKEN" \
          -H "Content-Type: application/json" \
          -d "$BODY")
        lan_print_result "$RESULT" "LAN ON for $3"
        ;;

      off)
        if [ -z "$3" ]; then echo "Usage: nxtech lan off <machineId>"; exit 1; fi
        if ! [[ "$3" =~ ^[0-9A-Fa-f]{16}$ ]]; then echo "✗ machineId must be 16 hex characters."; exit 1; fi
        RESULT=$(curl -s -X PATCH "$BASE_URL/subscribers/$3/lan" \
          -H "Authorization: Bearer $ADMIN_TOKEN" \
          -H "Content-Type: application/json" \
          -d '{"enabled":false}')
        lan_print_result "$RESULT" "LAN OFF for $3 (ends at the end of the day it was switched off, Manila)"
        ;;

      log)
        if [ -z "$3" ]; then echo "Usage: nxtech lan log <machineId>"; exit 1; fi
        if ! [[ "$3" =~ ^[0-9A-Fa-f]{16}$ ]]; then echo "✗ machineId must be 16 hex characters."; exit 1; fi
        echo ""
        echo "=== LAN renewals for $3 ==="
        curl -s "$BASE_URL/lan/renewals?machineId=$3&limit=50" \
          -H "Authorization: Bearer $ADMIN_TOKEN" | \
          node -e "
            const d = JSON.parse(require('fs').readFileSync('/dev/stdin','utf8'));
            if (!d.renewals) { console.log('  ✗ ' + (d.error || 'request failed')); process.exit(1); }
            if (!d.renewals.length) { console.log('  (none)'); process.exit(); }
            d.renewals.forEach(r => {
              console.log(r.time + ' | ' + String(r.status).padEnd(14) + ' | end=' + (r.end||'-') +
                ' | token=' + (r.tokenId||'-') + ' | ip#' + r.ipHash);
            });
          "
        echo ""
        ;;

      *)
        show_help
        ;;
    esac
    ;;

  *)
    show_help
    ;;
esac
