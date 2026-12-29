# Reference template for narrow AppArmor 4.0 confinement of bubblewrap sandboxes.
# Keeps kernel.apparmor_restrict_unprivileged_userns=1 enabled host-wide
# so non-bwrap binaries remain blocked from creating unprivileged userns.
# Syntax-verified with apparmor_parser in CI; not loaded into kernel on hosted
# CI runners and not yet runtime-tested with live bwrap invocation.

abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(enforce) {
  include <abstractions/base>

  userns,

  # Read-only OS runtime trees
  / r,
  /bin/** mr,
  /lib/** mr,
  /lib64/** mr,
  /usr/** mr,
  /etc/ld.so.cache r,
  /etc/ssl/certs/** r,

  # Ephemeral sandbox scratch workspace (non-executable, W^X)
  /tmp/sandbox-** rwkl,
  /dev/shm/sandbox-** rwkl,

  # Explicitly deny sensitive host credential & privilege files
  deny /etc/shadow rwlx,
  deny /etc/gshadow rwlx,
  deny /etc/sudoers rwlx,
  deny /etc/sudoers.d/** rwlx,
  deny @{HOME}/.ssh/** rwlx,
  deny @{HOME}/.gnupg/** rwlx,
  deny @{HOME}/.aws/** rwlx,
  deny @{HOME}/**/*vault* rwlx,
  deny /proc/*/mem rwlx,
  deny /sys/kernel/security/** rwlx,

  # Drop dangerous capabilities & raw network sockets
  deny capability sys_admin,
  deny capability sys_ptrace,
  deny capability net_raw,
  deny network raw,

  include if exists <local/bwrap>
}
