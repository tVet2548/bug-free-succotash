use relict_shim::{Call, Dispatcher, Kernel, Outcome, GUEST_BASE, PAGE_SIZE};
use Outcome::*;

fn call(k: &mut dyn Dispatcher, number: i32, args: &[u64]) -> Outcome {
    let mut registers = [0; 8];
    registers[..args.len()].copy_from_slice(args);
    k.dispatch(Call {
        number,
        args: registers,
    })
}

fn opened(k: &mut Kernel, path: &[u8], flags: u64) -> u64 {
    k.put_guest_bytes(GUEST_BASE, path).unwrap();
    match call(k, 5, &[GUEST_BASE, flags]) {
        BsdOk(fd) => fd,
        result => panic!("open: {result:?}"),
    }
}

#[test]
fn open_resolves_vfs_alias_and_blocks_escape() {
    let mut k = Kernel::default();
    let a = opened(&mut k, b"/var/test\0", 0x202);
    let b = opened(&mut k, b"/private/var/test\0", 0);
    assert_ne!(a, b);
    k.put_guest_bytes(GUEST_BASE, b"/../../etc/passwd\0")
        .unwrap();
    assert_eq!(call(&mut k, 5, &[GUEST_BASE, 0]), BsdError(22));
}

#[test]
fn read_copies_bytes_and_advances_cursor() {
    let mut k = Kernel::default();
    let writer = opened(&mut k, b"/tmp/example\0", 0x201);
    let addr = GUEST_BASE + 128;
    k.put_guest_bytes(addr, b"abc").unwrap();
    assert_eq!(call(&mut k, 4, &[writer, addr, 3]), BsdOk(3));
    let reader = opened(&mut k, b"/private/tmp/example\0", 0);
    assert_eq!(call(&mut k, 3, &[reader, u64::MAX, 1]), BsdError(14));
    assert_eq!(call(&mut k, 3, &[reader, addr, 2]), BsdOk(2));
    assert_eq!(k.guest_bytes(addr, 2).unwrap(), b"ab");
    assert_eq!(call(&mut k, 3, &[reader, addr, 2]), BsdOk(1));
    assert_eq!(k.guest_bytes(addr, 1).unwrap(), b"c");
    assert_eq!(call(&mut k, 3, &[reader, addr, 2]), BsdOk(0));
}

#[test]
fn write_checks_descriptor_and_memory() {
    let mut k = Kernel::default();
    let fd = opened(&mut k, b"/f\0", 0x202);
    assert_eq!(call(&mut k, 4, &[fd, u64::MAX, 1]), BsdError(14));
    assert_eq!(call(&mut k, 4, &[fd, GUEST_BASE, u64::MAX]), BsdError(22));
    assert_eq!(call(&mut k, 4, &[fd, GUEST_BASE, 1]), BsdOk(1));
    assert_eq!(call(&mut k, 4, &[99, GUEST_BASE, 1]), BsdError(9));
    assert_eq!(call(&mut k, 4, &[1, GUEST_BASE, 2]), BsdOk(2));
    assert_eq!(k.output(1), Some(b"/f".as_slice()));
}

#[test]
fn close_invalidates_descriptor() {
    let mut k = Kernel::default();
    let fd = opened(&mut k, b"/f\0", 0x202);
    assert_eq!(call(&mut k, 6, &[fd]), BsdOk(0));
    assert_eq!(call(&mut k, 6, &[fd]), BsdError(9));
}

fn map(k: &mut Kernel, length: usize) -> Outcome {
    call(k, 197, &[0, length as u64, 3, 0x1002, u64::MAX, 0])
}

#[test]
fn mmap_rounds_and_zero_fills() {
    let mut k = Kernel::default();
    let BsdOk(addr) = map(&mut k, 1) else {
        panic!("mmap failed")
    };
    assert_eq!(addr % PAGE_SIZE as u64, 0);
    assert_eq!(k.guest_bytes(addr, PAGE_SIZE).unwrap(), vec![0; PAGE_SIZE]);
    assert_eq!(map(&mut k, usize::MAX), BsdError(22));
    assert_eq!(
        call(&mut k, 197, &[0, 1, 7, 0x1002, u64::MAX, 0]),
        BsdError(22)
    );
}

#[test]
fn munmap_can_split_a_mapping() {
    let mut k = Kernel::default();
    let BsdOk(addr) = map(&mut k, 3 * PAGE_SIZE) else {
        panic!("mmap failed")
    };
    let middle = addr + PAGE_SIZE as u64;
    let last = middle + PAGE_SIZE as u64;
    k.put_guest_bytes(last, b"z").unwrap();
    assert_eq!(call(&mut k, 73, &[middle + 1, 1]), BsdError(22));
    assert_eq!(call(&mut k, 73, &[middle, 1]), BsdOk(0));
    assert_eq!(k.guest_bytes(middle, 1), Err(14));
    assert_eq!(k.guest_bytes(addr, 1).unwrap(), b"\0");
    assert_eq!(k.guest_bytes(last, 1).unwrap(), b"z");
}

#[test]
fn exit_ends_only_the_simulated_process() {
    let mut k = Kernel::default();
    assert_eq!(call(&mut k, 1, &[0x122]), Exit(0x22));
    assert_eq!(call(&mut k, 20, &[]), Exited);
}

#[test]
fn getpid_returns_guest_identity() {
    assert_eq!(call(&mut Kernel::default(), 20, &[]), BsdOk(1));
}

#[test]
fn mach_task_self_returns_guest_port() {
    assert_eq!(call(&mut Kernel::default(), -28, &[]), Mach(1));
}

#[test]
fn mach_reply_port_returns_distinct_guest_port() {
    let mut k = Kernel::default();
    let reply = call(&mut k, -26, &[]);
    assert_eq!(reply, Mach(2));
    assert_ne!(reply, call(&mut k, -28, &[]));
}

#[test]
fn mach_reply_port_allocates_in_each_guest_task() {
    use relict_shim::{Arm64Reply, ARM64_CARRY};

    let mut a = Kernel::default();
    let mut b = Kernel::default();
    assert_eq!(call(&mut a, -26, &[]), Mach(2));
    assert_eq!(call(&mut a, -26, &[u64::MAX; 8]), Mach(3));
    assert_eq!(call(&mut b, -26, &[]), Mach(2));
    assert_eq!(call(&mut a, -28, &[]), Mach(1));
    assert_eq!(call(&mut b, -28, &[]), Mach(1));
    assert_eq!(
        call(&mut a, -26, &[]).arm64_reply(ARM64_CARRY),
        Arm64Reply::Mach { x0: 4 }
    );
    assert_eq!(call(&mut b, -26, &[]), Mach(3));
}

#[test]
fn unknown_numbers_are_logged_with_their_sign() {
    let mut k = Kernel::default();
    for n in [0, 9999, i32::MIN] {
        assert_eq!(call(&mut k, n, &[]), Unsupported(n));
    }
    assert_eq!(call(&mut k, 9999, &[]), Unsupported(9999));
    assert_eq!(k.unsupported_log().len(), 3);
    assert_eq!(k.unsupported_log().get(&9999), Some(&2));
    assert_eq!(k.unsupported_log().get(&i32::MIN), Some(&1));
    assert_eq!(call(&mut k, 20, &[]), BsdOk(1));
}

#[test]
fn bad_path_pointer_and_unsupported_flags_are_rejected() {
    let mut k = Kernel::default();
    assert_eq!(call(&mut k, 5, &[u64::MAX, 0]), BsdError(14));
    assert_eq!(call(&mut k, 5, &[GUEST_BASE, 0x800]), BsdError(22));
}

#[test]
fn darwin_replies_set_only_the_bsd_carry_bit() {
    use relict_shim::{Arm64Reply, ARM64_CARRY};
    let flags = 0x9000_0000;
    assert_eq!(
        BsdError(14).arm64_reply(flags),
        Arm64Reply::Bsd {
            x0: 14,
            x1: 0,
            pstate: flags | ARM64_CARRY
        }
    );
    assert_eq!(
        Unsupported(9999).arm64_reply(flags),
        Arm64Reply::Bsd {
            x0: 78,
            x1: 0,
            pstate: flags | ARM64_CARRY
        }
    );
    assert_eq!(
        BsdOk(7).arm64_reply(flags | ARM64_CARRY),
        Arm64Reply::Bsd {
            x0: 7,
            x1: 0,
            pstate: flags
        }
    );
    assert_eq!(
        Unsupported(-900).arm64_reply(flags),
        Arm64Reply::Mach { x0: 4 }
    );
    assert_eq!(Exit(0).arm64_reply(flags), Arm64Reply::Stop);
}

#[test]
fn privileged_calls_are_denied_before_reading_arguments() {
    let mut k = Kernel::default();
    for n in [
        23, 50, 51, 55, 61, 80, 85, 122, 140, 159, 167, 181, 182, 183, 351, 359, 424, 439, 518,
        526, 527,
    ] {
        assert_eq!(call(&mut k, n, &[u64::MAX; 8]), BsdError(1), "selector {n}");
    }
    assert!(k.unsupported_log().is_empty());
    assert_eq!(call(&mut k, 20, &[]), BsdOk(1));
}

#[test]
fn unknown_log_caps_memory_and_does_not_log_tracked_numbers_twice() {
    let mut k = Kernel::default();
    for n in 9000..9100 {
        assert_eq!(call(&mut k, n, &[]), Unsupported(n));
    }
    assert_eq!(k.unsupported_log().len(), 64);
    assert_eq!(k.unsupported_overflow(), 36);
    assert_eq!(call(&mut k, 9000, &[]), Unsupported(9000));
    assert_eq!(k.unsupported_log().get(&9000), Some(&2));
    assert_eq!(k.unsupported_overflow(), 36);
}

#[test]
fn read_checks_buffer_even_at_eof_and_handles_zero_length() {
    let mut k = Kernel::default();
    let fd = opened(&mut k, b"/empty\0", 0x200);
    assert_eq!(call(&mut k, 3, &[fd, u64::MAX, 1]), BsdError(14));
    assert_eq!(
        call(&mut k, 3, &[fd, GUEST_BASE + PAGE_SIZE as u64 - 1, 2]),
        BsdError(14)
    );
    assert_eq!(call(&mut k, 3, &[fd, GUEST_BASE, u64::MAX]), BsdError(22));
    assert_eq!(call(&mut k, 3, &[fd, u64::MAX, 0]), BsdOk(0));
}

#[test]
fn seeded_dispatch_fuzz() {
    use relict_shim::{Arm64Reply, ARM64_CARRY};
    let mut state = 0x5a19_c0de_a2ff_ca81_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let selectors = [-28, -26, 1, 3, 4, 5, 6, 20, 55, 73, 197];
    let mut k = Kernel::default();
    let mut exercised = [false; 11];
    for i in 0..100_000 {
        let mut args: [u64; 8] = std::array::from_fn(|_| next());
        let number = if i % 2 == 0 {
            let slot = (next() % selectors.len() as u64) as usize;
            exercised[slot] = true;
            selectors[slot]
        } else {
            next() as i32
        };
        if i % 3 == 0 {
            args[0] %= 8;
            args[1] = GUEST_BASE + next() % (PAGE_SIZE as u64 + 8);
            args[2] %= 32;
        }
        let outcome = call(&mut k, number, &args);
        match outcome.arm64_reply(ARM64_CARRY) {
            Arm64Reply::Bsd { x0, x1, pstate } => {
                assert!(number >= 0);
                assert_eq!(x1, 0);
                if matches!(outcome, BsdError(_) | Unsupported(_)) {
                    assert_ne!(x0, 0);
                    assert_eq!(pstate, ARM64_CARRY);
                } else {
                    assert_eq!(pstate, 0);
                }
            }
            Arm64Reply::Mach { .. } => assert!(number < 0),
            Arm64Reply::Stop => {
                assert_eq!(number, 1);
                k = Kernel::default();
            }
        }
    }
    assert!(exercised.into_iter().all(|seen| seen));
}

#[test]
fn csops_denial_preserves_output_and_sets_carry() {
    use relict_shim::{Arm64Reply, ARM64_CARRY, DARWIN_EPERM};
    let mut k = Kernel::default();
    k.put_guest_bytes(GUEST_BASE, b"test").unwrap();
    let status = call(&mut k, 169, &[0, 0, GUEST_BASE, 4]);
    assert_eq!(
        status.arm64_reply(0),
        Arm64Reply::Bsd {
            x0: DARWIN_EPERM.into(),
            x1: 0,
            pstate: ARM64_CARRY,
        }
    );
    assert_eq!(call(&mut k, 169, &[0, 999, GUEST_BASE, 4]), BsdError(22));
    assert_eq!(k.guest_bytes(GUEST_BASE, 4).unwrap(), b"test");
}

#[test]
fn issetugid_tracks_successful_changes_per_process() {
    use relict_shim::{Arm64Reply, ARM64_CARRY, DARWIN_EPERM};
    let mut k = Kernel::default();
    assert_eq!(call(&mut k, 23, &[0]), BsdError(DARWIN_EPERM));
    assert_eq!(call(&mut k, 327, &[u64::MAX; 8]), BsdOk(0));

    k.mark_credential_change();
    assert_eq!(
        call(&mut k, 327, &[]).arm64_reply(ARM64_CARRY),
        Arm64Reply::Bsd {
            x0: 1,
            x1: 0,
            pstate: 0,
        }
    );
    k.mark_credential_change(); // Restore the prior IDs.
    assert_eq!(call(&mut k, 327, &[]), BsdOk(1));
    assert_eq!(call(&mut Kernel::default(), 327, &[]), BsdOk(0));
}

#[test]
fn stat64_preserves_absent_unknown_and_present_cache_states() {
    let mut records = [0_u8; 580];
    records[290] = 1;
    records[291 + 96..291 + 104].copy_from_slice(&0x1_0000_0001_i64.to_le_bytes());
    let mut k = Kernel::with_cache_metadata(&records).unwrap();
    let output = GUEST_BASE + PAGE_SIZE as u64 - 144;
    let args = [GUEST_BASE, output];
    k.put_guest_bytes(output, &[0xaa; 144]).unwrap();
    for (path, error) in [
        ("enable-dylibs-to-override-cache", 2),
        ("dyld_shared_cache_arm64.development", 2),
        ("no-dyld2-accelerator-tables", 2),
        ("unknown", 78),
    ] {
        let path = format!("/System/Library/Caches/com.apple.dyld/{path}\0");
        k.put_guest_bytes(GUEST_BASE, path.as_bytes()).unwrap();
        assert_eq!(call(&mut k, 338, &args), BsdError(error));
    }
    let regular = b"/System/Library/./Caches/com.apple.dyld/dyld_shared_cache_arm64\0";
    k.put_guest_bytes(GUEST_BASE, regular).unwrap();
    assert_eq!(call(&mut k, 5, &[GUEST_BASE, 0x202]), BsdError(30));
    assert_eq!(call(&mut k, 338, &[0, output]), BsdError(14));
    assert_eq!(call(&mut k, 338, &[GUEST_BASE, output + 1]), BsdError(14));
    assert_eq!(k.guest_bytes(output, 144).unwrap(), &[0xaa; 144]);
    assert_eq!(call(&mut k, 338, &args), BsdOk(0));
    assert_eq!(k.guest_bytes(output, 144).unwrap(), &records[291..435]);

    let mut other = Kernel::default();
    other.put_guest_bytes(GUEST_BASE, regular).unwrap();
    assert_eq!(call(&mut other, 338, &args), BsdError(78));
}

#[test]
fn invalid_cache_inventory_is_rejected() {
    let mut records = [0_u8; 580];
    assert!(Kernel::with_cache_metadata(&records[..435]).is_err());
    records[145] = 2;
    assert!(Kernel::with_cache_metadata(&records).is_err());
    records[145] = 0;
    records[146] = 1;
    assert!(Kernel::with_cache_metadata(&records).is_err());
}
