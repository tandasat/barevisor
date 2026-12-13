pub fn panic_impl(info: &core::panic::PanicInfo<'_>) -> ! {
    super::serial_logger::panic_log(info);
    loop {
        unsafe {
            x86::irq::disable();
            x86::halt();
        };
    }
}
