#!/bin/sh
# Each change must break the corresponding public behavior, not compilation.
set -eu
base=$(mktemp -d "${TMPDIR:-/tmp}/relay-policy.XXXXXX")
echo "Policy mutation copies and logs: $base"
mutate() {
    name=$1 suite=$2 filter=$3 file=$4 edit=$5
    dir=$base/$name
    mkdir -p "$dir/third_party"
    cp -r third_party/russh third_party/smoltcp third_party/boringtun "$dir/third_party/"
    cp -r Cargo.toml Cargo.lock crates web clippy.toml "$dir/"
    src=$dir/crates/relay-platform/src
    sed -i "$edit" "$src/$file.rs"
    diff -ur crates/relay-platform/src "$src" >"$dir/delta" || test $? -eq 1
    test -s "$dir/delta"
    rc=0
    cargo test --offline --locked --jobs 8 --target-dir "$base/target" --manifest-path "$dir/Cargo.toml" --test "$suite" "$filter" -- --test-threads=1 >"$dir/log" 2>&1 || rc=$?
    echo "$name $rc"
    test "$rc" -ne 0 && grep "^test $filter .*FAILED" "$dir/log" || { tail -12 "$dir/log"; exit 1; }
}
d=store/restricted_destinations
x=only_real_admin_writes_can_grant_an_exemption
mutate append restricted_destinations "$x" "$d" 's/rule.deny_destinations = list;/rule.deny_destinations = entries;/'
mutate owner restricted_destinations "$x" "$d" 's/if owner_admin {/if false {/'
mutate actor restricted_destinations "$x" "$d" 's/let actor_admin = enabled_system_admin(conn, \&actor.id)?;/let actor_admin = true;/'
mutate unchanged restricted_destinations "$x" "$d" 's/!restricted::carries_all(\&p.deny_destinations)/restricted::carries_all(\&p.deny_destinations)/'
mutate health health the_server_outbound_rule_set_also_judges_health_probes engine '/let addresses = rule.permitted(\&target, addresses).map_err(|error| {/,/^    })?;/d'
mutate dns network_features the_outbound_rule_set_judges_a_rules_dns_servers_at_each_resolution network 's/if !self.firewall.server_outbound() {/if true {/'
t=store/reverse_tunnels
l=only_an_enabled_system_administrator_lifts_a_restriction_and_it_is_audited
e=edits_only_restrict_a_tunnel_unless_its_target_is_chosen_again
mutate role reverse_tunnels the_controllers_own_actors_never_lift_a_restriction "$t" 's/is_enabled_system_admin(conn, \&actor.id)?/actor.role == Role::SystemAdmin/'
mutate legacy reverse_tunnels a_tunnel_saved_by_0_150_0_loses_its_restriction_and_follows_its_owner "$t" 's/None => !owner_is_system_admin(conn, \&tunnel.owner_id)?,/None => false,/'
mutate sync reverse_tunnels a_tunnel_is_judged_once_when_it_is_written "$t" 's/restricted_destinations: effective(conn, tunnel)?/restricted_destinations: !owner_is_system_admin(conn, \&tunnel.owner_id)?/'
mutate sticky reverse_tunnels "$e" "$t" 's/before || judge/judge/'
mutate move reverse_tunnels "$e" "$t" 's/input.target != old.target {/input.target != old.target || input.private_node_id != old.private_node_id {/'
mutate create reverse_tunnels "$l" "$t" '0,/if input.lift_restriction {/s//if false {/'
mutate silent reverse_tunnels "$l" "$t" '/if !is_enabled_system_admin(\&tx, \&actor.id)? {/,/^            }/d'
mutate audit reverse_tunnels "$l" "$t" 's/"reverse_tunnel.lift_restriction"/"reverse_tunnel.update"/'
mutate shortcut reverse_tunnels the_private_end_holds_its_targets_to_its_outbound_set reverse_mux/managed 's/if !restricted \&\& !firewall.server_outbound()/if !firewall.server_outbound()/'
