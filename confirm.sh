#!/bin/sh
# independent confirmation through the real codec crates
run(){ echo "\$ confirm $1 \"$2\""; ./target/release/confirm $1 "$2" 2>&1; }
run "postcard fixtures/edge/variant_insert.old.rs fixtures/edge/variant_insert.new.rs - new-reads-old" "01 00"
run "bincode1 fixtures/edge/field_swap.old.rs fixtures/edge/field_swap.new.rs - new-reads-old" "01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
run "postcard fixtures/edge/signedness.old.rs fixtures/edge/signedness.new.rs - new-reads-old" "01"
run "postcard fixtures/edge/bound_break.old.rs fixtures/edge/bound_break.new.rs - new-reads-old" "03 00 00 00"
run "postcard fixtures/limits/map_dup.old.rs fixtures/limits/map_dup.new.rs - new-reads-old" "02 01 01 01 01"
echo
echo '$ misdecode <dora fixture> --codec bincode2 --max-paths 1000'
./target/release/misdecode fixtures/dora/old.rs fixtures/dora/new.rs --type DataflowRecord --codec bincode2 --max-paths 1000 > /tmp/u.txt; rc=$?
cut -c1-200 /tmp/u.txt; echo "exit=$rc"
