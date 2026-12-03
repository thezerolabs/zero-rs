#!/bin/sh
# Makes v50.txt: the layouts of rdma-core's verbs header that the binding keeps
# by hand, and a compiled check of every call's signature in calls.txt.
#
#   gen.sh <rdma-core source tree> <its release archive> <scratch directory> [calls file]
#
# Writes v50.txt to standard output. Needs only a C compiler (cc); installs
# nothing and writes only inside the scratch directory. Never part of the
# build: neither cargo nor the gate runs it.
set -eu

# Absolute, since the include shim's links are resolved from where they lie.
src=$(cd "$1" && pwd)
archive=$2
work=$3
here=$(cd "$(dirname "$0")" && pwd)
calls=${4:-$here/calls.txt}

rm -rf "$work"
mkdir -p "$work/include/infiniband"

# rdma-core's own build makes an include/infiniband directory; the source tree
# has none. Link each header the compile asks for to its place in the tree:
# the verbs headers in libibverbs/, the kernel's in kernel-headers/rdma/.
linked=""
link_missing() {
	missing=$(sed -n 's/.*fatal error: infiniband\/\([A-Za-z0-9_]*\.h\): No such file.*/\1/p' "$1" | head -n 1)
	[ -n "$missing" ] || return 1
	# Linked once already and still missing: linking again cannot help.
	if [ -e "$work/include/infiniband/$missing" ] || [ -L "$work/include/infiniband/$missing" ]; then
		return 1
	fi
	for dir in libibverbs kernel-headers/rdma; do
		if [ -f "$src/$dir/$missing" ]; then
			ln -s "$src/$dir/$missing" "$work/include/infiniband/$missing" || return 1
			linked="$linked infiniband/$missing=$dir/$missing"
			return 0
		fi
	done
	return 1
}

# The exported ibv_query_port fills struct _compat_ibv_port_attr, which only
# libibverbs/verbs.c defines. Take its definition from there, as it stands.
sed -n '/^struct _compat_ibv_port_attr {/,/^};/p' "$src/libibverbs/verbs.c" > "$work/compat_port_attr.h"
grep -q 'link_layer' "$work/compat_port_attr.h"

cflags="-std=gnu11 -Wall -Wextra -Werror -I$work/include -I$src/kernel-headers -I$work"
tries=0
until cc $cflags -o "$work/gen" "$here/gen.c" 2> "$work/cc.err"; do
	tries=$((tries + 1))
	if [ $tries -gt 20 ] || ! link_missing "$work/cc.err"; then
		cat "$work/cc.err" >&2
		exit 1
	fi
done

# Each line of the call list becomes an assignment of the C name to a pointer
# of the C type: an exported function by its name, a table entry through
# struct ibv_context_ops. Bare names, so that the header's function-like
# macros (ibv_query_port, ibv_reg_mr) are not expanded.
{
	echo '#include <infiniband/verbs.h>'
	grep -v '^#' "$calls" | grep -v '^[[:space:]]*$' | while IFS='|' read -r name version ctype rtype; do
		name=$(echo "$name" | tr -d ' ')
		version=$(echo "$version" | tr -d ' ')
		decl=$(echo "$ctype" | sed 's/^ *//; s/ *$//; s/(\*)/(*p)/')
		if [ "$version" = table ]; then
			echo "void check_$name(struct ibv_context_ops *o);"
			echo "void check_$name(struct ibv_context_ops *o) { $decl = o->$name; (void)p; }"
		else
			echo "void check_$name(void);"
			echo "void check_$name(void) { $decl = $name; (void)p; }"
		fi
	done
} > "$work/calls_check.c"
entries=$(grep -c '^void check_.*{' "$work/calls_check.c")
cc $cflags -Wmissing-prototypes -c -o "$work/calls_check.o" "$work/calls_check.c"

sum=$(sha256sum "$archive" | cut -d ' ' -f 1)
compiler=$(cc --version | head -n 1)
echo "# The layouts of rdma-core v50.0's verbs header, for layouts_match_the_v50_header."
echo "# Made by crates/io/src/rdma/layout/gen.sh from gen.c; do not edit."
echo "# Archive: $(basename "$archive"), sha256 $sum"
echo "# Compiler: $compiler"
echo "# Command: gen.sh <tree> $(basename "$archive") <scratch>"
echo "# Headers linked by the include shim:$linked"
echo "# Call list: $entries entries of calls.txt compiled with -Werror against these headers: passed"
"$work/gen"
