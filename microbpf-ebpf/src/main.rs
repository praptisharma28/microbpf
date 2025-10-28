#![no_std] // no std in kernel space
#![no_main] //no standard main func as ebpf has its own entrypoint

use aya_ebpf::{macros::tracepoint, programs::TracePointContext, maps::HashMap}; //macros and context
use aya_ebpf::macros::map; //to define ebpf maps

//hashmap will live in ebpf memory, mao is shared between kernel and userspace
// map to score syscall count

#[map]
static mut SYSCALL_COUNT: HashMap<u32, u64>= HashMap::with_max_entries(1,0); //using 0 as the key and counter value
// this macro marks this function as a tracepoint eBPF program
// this eBPF verifier will check this function before loading it
#[tracepoint]
pub fn microbpf(ctx: TracePointContext)-> u32{
    //call our main logic, handle any errors
    //return 0 on success or error code on failure
    match try_microbpf(ctx){
        Ok(ret)=>ret,
        Err(ret) => ret,
    }
}

//actual logic, takes tracepoint context, to get syscall args
fn try_microbpf(_ctx: TracePointContext)->Result<u32, u32>{
    //define the key we will use in our hashmap, we only have 1 counter, so we use key 0
    let key:u32=0;
    //look up the current count in the map
    //if it doesnt exist yet, default to 0
    // .copied() converts &u64 to u64
    // unsafe: ebpf map operations require unsafe blocks
    let count = unsafe{SYSCALL_COUNT.get(&key).copied().unwrap_or(0)};
    //increment by 1, insert(key, value, flags), flags=0 means create or update
    //.map_Err coverts any err to our error type (1u32)
    unsafe{
        SYSCALL_COUNT.insert(&key, &(count + 1), 0).map_err(|_| 1u32)?;
    }
    //return 0 to indicate success to kernel
    Ok(0)
}

//handle panics in no_std env, we cant panic normally
#[panic_handler]
fn panic(_info:&core::panic::PanicInfo)-> !{
    //infinite loop, should never be reached
    unsafe {core::hint::unreachable_unchecked()}
}

//  Why unsafe in Rust?

//   Rust's safety guarantees don't work in kernel space. Here's why:

//   1. No memory safety verification: The eBPF verifier (kernel's checker)
//   ensures safety, not Rust's compiler
//   2. Direct memory access: eBPF maps are shared memory between kernel and
//   userspace - Rust can't track this
//   3. Concurrent access: Multiple CPU cores might access the map simultaneously,
//    and Rust can't guarantee the usual ownership rules

//   Why eBPF map operations require unsafe?

//   unsafe { SYSCALL_COUNT.get(&key) }

//   Because:
//   - Shared mutable state: The map is static mut - multiple threads/cores can
//   access it
//   - Kernel memory: You're directly accessing kernel memory structures
//   - No Rust ownership: The eBPF verifier handles safety, not Rust's borrow
//   checker
//   - Race conditions possible: Another CPU could modify the map while you're
//   reading it

//   The eBPF verifier will still check that your program is safe before loading
//   it into the kernel!