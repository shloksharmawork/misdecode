#!/bin/sh
run(){ n=$1; shift; echo; echo "\$ misdecode fixtures/edge/$n.old.rs fixtures/edge/$n.new.rs $*"; ./target/release/misdecode fixtures/edge/$n.old.rs fixtures/edge/$n.new.rs "$@" 2>&1; echo "exit=$?"; }
run variant_insert --codec postcard; run field_swap --codec bincode1; run variant_append --codec postcard; run signedness --codec postcard
run rename --codec postcard; run rename --codec postcard --rename src=source; run skip_attr --codec postcard
run bound_break --codec postcard; run bound_break --codec postcard --bound 3
echo; echo "# version history: adjacent pairs are not enough"
for p in "v1 v2" "v2 v3" "v1 v3"; do set -- $p; echo; echo "\$ misdecode history/$1.rs history/$2.rs --codec postcard"; ./target/release/misdecode fixtures/history/$1.rs fixtures/history/$2.rs --codec postcard; echo "exit=$?"; done
