//! Laboratory mediation. Only bounded input records cross into the user driver.
//! The USB profile accepts a private IOMMU grant. User actors have no MMIO or block-device handles.
use super::*;
#[cfg(feature = "input-6d-xhci")]
#[allow(dead_code)]
#[path = "../../../../../user/input/hid.rs"]
mod hid_contract;
#[cfg(feature = "input-6d-xhci")]
mod native;
#[cfg(feature = "nsh-novafs-6f")]
mod volume;

/// Read-only observation for the QEMU owner; only the kernel records the death of the focus.
#[cfg(feature = "nsh-hid-6e")]
#[used]
#[unsafe(no_mangle)]
static NOVA6E_FOCUS_LEFT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

const DRIVER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/input-driver.bin"));
const SESSION: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/input-session.bin"));

fn restrict(s: &mut Core, pid: Pid, key: u64, rights: u32) -> Res<()> {
    let node = s.ipc.lookup(pid, key, ALL)?;
    s.ipc.nodes.get_mut(node.id.slot()).rights = rights;
    Ok(())
}

fn publish(
    ps2: bool,
    shell: bool,
    fr: bool,
    echo: Option<crate::console::InputEcho>,
    #[cfg(feature = "nsh-novafs-6f")] mount: Option<(u64, &[u64;24], &mut Option<volume::Services>)>,
) -> Res<([Child; 3], u64, u64)> {
    #[cfg(feature = "nsh-hid-6e")]
    let focused: &[u8] = if shell { include_bytes!(concat!(env!("OUT_DIR"), "/shell.elf")) } else { SESSION };
    #[cfg(not(feature = "nsh-hid-6e"))]
    let focused = SESSION;
    #[cfg(feature = "nsh-novafs-6f")]
    let mounted = mount.is_some();
    #[cfg(not(feature = "nsh-novafs-6f"))]
    let mounted = false;
    let ordinary = || launch([(focused, ALL), (DRIVER, SEND), (SESSION, 0)]);
    #[cfg(feature = "nsh-novafs-6f")]
    let children = if let Some((key, frames, slot)) = mount {
        let (children, services) = volume::Services::publish(fr, key, frames)?;
        *slot = Some(services);
        children
    } else { ordinary()? };
    #[cfg(not(feature = "nsh-novafs-6f"))]
    let children = ordinary()?;
    let [client, driver, observer] = children.each_ref().map(|c| c.0);
    let setup = with(|s| {
        let events = if mounted {
            let sender = s.ipc.caps(driver).ok_or(DENIED)?.bootstrap;
            let node = s.ipc.lookup(driver, sender, SEND)?;
            s.ipc.node(s.ipc.ends.get(node.endpoint.slot()).root).ok_or(DENIED)?.key
        } else { s.ipc.caps(client).ok_or(DENIED)?.bootstrap };
        let raw = s.ipc.create(driver)?;
        if !mounted { restrict(s, client, events, RECEIVE)?; }
        restrict(s, driver, raw, RECEIVE)?;
        if !mounted { configure_session(s, client, 0, (if shell { 0x6e00 } else { 0 }) | u64::from(fr)); }
        configure_session(s, driver, raw, u64::from(ps2));
        configure_session(s, observer, events, 2);
        let space = s.processes.get(driver).space.as_ref().unwrap();
        heap::with_pages(|m| {
            space.write_data(m, 2, u64::from(HZ));
            if mounted { space.write_data(m, 3, 0x6f); }
            Ok(())
        })
        .unwrap();
        s.processes.get_mut(client).terminal = crate::terminal::OUTPUT;
        if mounted { s.processes.get_mut(client).terminal |= crate::terminal::LAUNCH; }
        #[cfg(feature = "nsh-hid-6e")]
        if shell {
            s.processes.get_mut(client).terminal |= crate::terminal::ERROR | crate::terminal::EDIT;
            let space = s.processes.get(client).space.as_ref().unwrap();
            let columns = echo.as_ref().map_or(80, |display| display.columns());
            heap::with_pages(|m| { space.write_data(m, 2, columns as u64); Ok(()) }).unwrap();
            let (data, stack) = space.page_counts();
            s.input_last_pages = data + stack;
            s.input_peak_pages = s.input_last_pages;
            s.input_shell = Some(client);
        }
        s.input_display = echo.map(|display| (client, display));
        #[cfg(feature = "nsh-hid-6e")]
        if shell && let Some((_, display)) = &mut s.input_display { display.enable_caret(); }
        let pages = |p| s.processes.get(p).space.as_ref().unwrap().page_counts();
        hal::log(format_args!(
            "INPUT6D pages driver={:?} session={:?} probe={:?}",
            pages(driver),
            pages(client),
            pages(observer)
        ));
        Ok((raw, events))
    });
    match setup {
        Ok((raw, events)) => Ok((children, raw, events)),
        Err(e) => {
            for c in children {
                retire_unpublished(c)
            }
            Err(e)
        }
    }
}

fn offer(pid: Pid, key: u64, b: &[u8]) -> Res<()> {
    with(|s| {
        let n = s.ipc.lookup(pid, key, RECEIVE)?;
        let ep = s.ipc.ends.get(n.endpoint.slot());
        if n.rights != RECEIVE || ep.root != n.id || ep.owner != pid.number {
            return Err(DENIED);
        }
        if ep.len == ep.deposits.len() {
            return Err(WOULD_BLOCK);
        }
        let rank = s.ipc.next_rank(n.endpoint)?;
        let mut msg = Message {
            tag: ticks().saturating_mul(1000) / u64::from(HZ),
            ..Message::EMPTY
        };
        msg.bytes
            .get_mut(..b.len())
            .ok_or(LIMIT)?
            .copy_from_slice(b);
        msg.len = b.len() as u32;
        let ep = s.ipc.ends.get_mut(n.endpoint.slot());
        let at = (ep.head + ep.len) % ep.deposits.len();
        ep.deposits[at] = Deposit {
            rank,
            msg,
            admitted: metrics::stamp(),
        };
        ep.len += 1;
        s.ipc.signal_heads();
        s.flush_ipc();
        Ok(())
    })
}

fn shut(pid: Pid, key: u64) {
    with(|s| {
        if let Ok(n) = s.ipc.lookup(pid, key, RECEIVE) {
            s.ipc.close(n);
            s.ipc.signal_heads();
            s.flush_ipc();
            s.ipc.collect()
        }
    })
}

/// Private laboratory UART framing: one length byte followed by a complete record.
struct Source {
    ps2: bool,
    #[cfg(feature = "input-6d-xhci")]
    native: Option<native::Native>,
    buf: [u8; 128],
    want: usize,
    used: usize,
    start: u64,
}
impl Source {
    fn poll(&mut self) -> Res<Option<usize>> {
        #[cfg(feature = "input-6d-xhci")]
        if let Some(p) = &mut self.native {
            return p.poll(&mut self.buf);
        }
        if self.ps2 {
            #[cfg(target_arch = "x86_64")]
            if let Some(byte) = crate::arch::keyboard::Keyboard::poll_port().map_err(|_| REFUSED)? {
                self.buf[..2].copy_from_slice(&[5, byte]);
                return Ok(Some(2));
            }
            return Ok(None);
        }
        if self.want == 0 {
            let Some(n) = crate::arch::serial::input() else {
                return Ok(None);
            };
            self.want = usize::from(n);
            if self.want == 0 || self.want > self.buf.len() {
                return Err(BAD_ARGUMENT);
            }
            self.used = 0;
            self.start = ticks();
        }
        while self.used < self.want {
            let Some(byte) = crate::arch::serial::input() else {
                if ticks().saturating_sub(self.start) > u64::from(HZ) * 2 {
                    return Err(TIMED_OUT);
                }
                return Ok(None);
            };
            self.buf[self.used] = byte;
            self.used += 1;
        }
        Ok(Some(core::mem::take(&mut self.want)))
    }
}

pub(crate) fn shared_volume(scenario: &[u8]) -> bool {
    cfg!(all(target_arch = "x86_64", feature = "nsh-novafs-6f1")) && scenario == b"input-usb-nsh-6f1-us"
}

pub(crate) fn run(
    scenario: &[u8],
    screen: Option<crate::hardware::framebuffer::Screen>,
) -> Res<()> {
    let ps2 = scenario.starts_with(b"input-ps2");
    if ps2 {
        #[cfg(target_arch = "x86_64")]
        crate::arch::keyboard::Keyboard::enable_port().map_err(|_| REFUSED)?;
        #[cfg(not(target_arch = "x86_64"))]
        return Err(REFUSED);
    }
    let is_native = scenario.starts_with(b"input-usb-");
    #[cfg(feature = "input-6d-xhci")]
    let native = if is_native {
        Some(native::Native::open(shared_volume(scenario))?)
    } else {
        None
    };
    #[cfg(not(feature = "input-6d-xhci"))]
    if is_native {
        return Err(REFUSED);
    }
    let shell = scenario.windows(5).any(|part| part == b"-nsh-");
    let echo = screen.and_then(crate::console::InputEcho::new);
    let start = with(|s| (ticks(), s.stats));
    #[cfg(feature = "nsh-novafs-6f")]
    let mut services = None;
    #[cfg(feature = "nsh-novafs-6f")]
    let key = if scenario.windows(4).any(|s| s == b"-6f-") || shared_volume(scenario) {
        Some(crate::hardware::block::open_focus(is_native).map_err(|e| {
            hal::log(format_args!("NOVA6F admission refusee {e:?}"));
            DENIED
        })?)
    } else { None };
    #[cfg(feature = "nsh-novafs-6f")]
    let mounted = if let Some(token) = key {
        match crate::hardware::block::private_frames() {
            Ok(frames) => Some((token, frames)),
            Err(_) => { let _ = crate::hardware::block::close_focus(); return Err(DENIED); }
        }
    } else { None };
    let launched = {
        let _guard = Guard::new();
        let result = publish(ps2, shell, scenario.ends_with(b"fr"), echo,
            #[cfg(feature = "nsh-novafs-6f")] mounted.as_ref().map(|(k, frames)| (*k, frames, &mut services)));
        #[cfg(feature = "nsh-novafs-6f")]
        if result.is_err() && let Some(s) = services.take() { s.undo(); }
        result
    };
    #[cfg(feature = "nsh-novafs-6f")]
    if launched.is_err() && key.is_some() {
        let _ = crate::hardware::block::close_focus();
    }
    let ([client, driver, observer], raw, events) = launched?;
    let mut src = Source {
        ps2,
        #[cfg(feature = "input-6d-xhci")]
        native,
        buf: [0; 128],
        want: 0,
        used: 0,
        start: 0,
    };
    let mut pending = None;
    let mut end_requested = None;
    let mut client_left = false;
    let status = loop {
        #[cfg(feature = "nsh-novafs-6f")]
        if services.is_some() && key.is_some_and(|k| !crate::hardware::block::focus_permits(k)) {
            if let Some(s) = &services { s.stop_requests(); }
            #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
            if shared_volume(scenario) && let Some(s)=services.take() {
                if let Err(error) = s.close(false) { break Err(error); }
                continue;
            }
            break Err(REVOKED);
        }
        if client.try_result().is_some() {
            client_left = true;
            #[cfg(feature = "nsh-hid-6e")]
            if shell && let Some(device) = &mut src.native && !device.retired() {
                NOVA6E_FOCUS_LEFT.store(1, core::sync::atomic::Ordering::Release);
                break device.finish_without_input();
            }
            break Ok(());
        }
        if let Some(outcome) = driver.try_result() {
            if outcome != Outcome::Exit(0) {
                break Err(REFUSED);
            }
            #[cfg(all(target_arch="x86_64",feature="nsh-novafs-6f1"))]
            if shared_volume(scenario) && src.native.as_ref().is_some_and(|n|n.retired()) {
                // END is in the private focus FIFO. A command already accepted by
                // nsh keeps its storage lease until it exits or that lease is revoked.
                sleep(1);
                continue;
            }
            let start = *end_requested.get_or_insert_with(ticks);
            if ticks().saturating_sub(start) >= 2 * u64::from(HZ) {
                break Err(TIMED_OUT);
            }
            sleep(1);
            continue;
        }
        if pending.is_none() {
            match src.poll() {
                Ok(v) => pending = v,
                Err(e) => break Err(e),
            }
        }
        if let Some(n) = pending {
            match offer(driver.0, raw, &src.buf[..n]) {
                Ok(()) => {
                    pending = None;
                    continue;
                }
                Err(WOULD_BLOCK) => (),
                Err(e) => break Err(e),
            }
        }
        sleep(1);
    };
    shut(driver.0, raw);
    shut(client.0, events);
    let outcomes = (driver.join(), client.join(), observer.join());
    hal::log(format_args!("INPUT6D actors {outcomes:?}"));
    with(|s| {
        s.input_display = None;
        #[cfg(feature = "nsh-hid-6e")]
        if s.input_shell.take().is_some() {
            hal::log(format_args!("NSH6E pages peak={} last={}", s.input_peak_pages, s.input_last_pages));
        }
        hal::log(format_args!(
            "INPUT6D ticks={} idle={} preemptions={} wakes={} hz={}",
            ticks().saturating_sub(start.0),
            s.stats.idle_ticks.saturating_sub(start.1.idle_ticks),
            s.stats.preemptions.saturating_sub(start.1.preemptions),
            s.stats.wakes.saturating_sub(start.1.wakes),
            HZ
        ));
    });
    #[cfg(feature = "nsh-novafs-6f")]
    if let Some(s) = services { s.close(status.is_ok())?; }
    status?;
    #[cfg(feature = "input-6d-xhci")]
    if src.native.as_ref().is_some_and(|n| !n.retired()) {
        hal::log(format_args!("INPUT6D native quarantine"));
        return Err(REVOKED);
    }
    // A completed native withdrawal and a clean driver/observer distinguish
    // an explicit shell exit status from an early failure with DMA still active.
    #[cfg(feature = "nsh-hid-6e")]
    if scenario.starts_with(b"input-usb-nsh-") && src.native.as_ref().is_some_and(|n| n.retired())
        && let (Outcome::Exit(0 | CLOSED | DENIED), Outcome::Exit(code @ 1..=255), Outcome::Exit(0)) = outcomes {
        hal::log(format_args!("NSH6E exit={code}"));
        return Err(code);
    }
    match outcomes {
        (Outcome::Exit(0), Outcome::Exit(0), Outcome::Exit(0)) => Ok(()),
        (Outcome::Exit(CLOSED | DENIED), Outcome::Exit(0), Outcome::Exit(0)) if client_left => {
            Ok(())
        }
        _ => Err(REFUSED),
    }
}
