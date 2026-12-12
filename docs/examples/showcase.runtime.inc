// Generated AMX data and recovery helpers. This file is part of the recovered project.
// Original DAT + 0x0; 1 cells, including reserved heap/stack where applicable.
new __d_memory_0[1];
#pragma unused __d_memory_0
// Original DAT + 0x4; 14 cells, including reserved heap/stack where applicable.
new __d_string_4[14] = "Welcome back.";
#pragma unused __d_string_4
// Original DAT + 0x3C; 4096 cells, including reserved heap/stack where applicable.
new __d_memory_3C[4096];
#pragma unused __d_memory_3C

// Original register state. Pointers in recovered code are byte offsets into the memory above.
new __d_pri, __d_alt, __d_stk = 16440, __d_frm, __d_hea = 60, __d_tmp;

stock __d_keep_memory()
{
    #emit const.pri __d_memory_0
    #emit const.pri __d_string_4
    #emit const.pri __d_memory_3C
    return 0;
}

#pragma naked
stock __d_read(address)
{
    #emit proc
    #emit load.s.pri address
    #emit const.alt __d_memory_0
    #emit add
    #emit load.i
    #emit retn
}

#pragma naked
stock __d_write(address, value)
{
    #emit proc
    #emit load.s.pri address
    #emit const.alt __d_memory_0
    #emit add
    #emit move.alt
    #emit load.s.pri value
    #emit stor.i
    #emit retn
}

#pragma naked
stock __d_physical(address)
{
    #emit proc
    #emit load.s.pri address
    #emit const.alt __d_memory_0
    #emit add
    #emit retn
}

#pragma naked
stock __d_pointer(const value[])
{
    #emit proc
    #emit load.s.pri value
    #emit const.alt __d_memory_0
    #emit sub
    #emit retn
}

#pragma naked
stock __d_reference(&value)
{
    #emit proc
    #emit load.s.pri value
    #emit const.alt __d_memory_0
    #emit sub
    #emit retn
}

#pragma naked
stock __d_ushr(value, count)
{
    #emit proc
    #emit load.s.pri value
    #emit load.s.alt count
    #emit shr
    #emit retn
}

#pragma naked
stock __d_sshr(value, count)
{
    #emit proc
    #emit load.s.pri value
    #emit load.s.alt count
    #emit sshr
    #emit retn
}

#pragma naked
stock __d_uless(a, b)
{
    #emit proc
    #emit load.s.pri a
    #emit load.s.alt b
    #emit less
    #emit retn
}

#pragma naked
stock __d_udiv(a, b)
{
    #emit proc
    #emit load.s.pri a
    #emit load.s.alt b
    #emit udiv
    #emit retn
}

#pragma naked
stock __d_umod(a, b)
{
    #emit proc
    #emit load.s.pri a
    #emit load.s.alt b
    #emit udiv
    #emit move.pri
    #emit retn
}

stock __d_fault(code)
{
    switch (code)
    {
        case 3: {
            #emit halt 3
        }
        case 4: {
            #emit halt 4
        }
        case 5: {
            #emit halt 5
        }
        case 6: {
            #emit halt 6
        }
        default: {
            #emit halt 6
        }
    }
    return 0;
}

#pragma naked
stock __d_lctrl_0()
{
    #emit proc
    #emit lctrl 0
    #emit retn
}

#pragma naked
stock __d_sctrl_0(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 0
    #emit retn
}

#pragma naked
stock __d_lctrl_1()
{
    #emit proc
    #emit lctrl 1
    #emit retn
}

#pragma naked
stock __d_sctrl_1(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 1
    #emit retn
}

#pragma naked
stock __d_lctrl_2()
{
    #emit proc
    #emit lctrl 2
    #emit retn
}

#pragma naked
stock __d_sctrl_2(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 2
    #emit retn
}

#pragma naked
stock __d_lctrl_3()
{
    #emit proc
    #emit lctrl 3
    #emit retn
}

#pragma naked
stock __d_sctrl_3(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 3
    #emit retn
}

#pragma naked
stock __d_lctrl_4()
{
    #emit proc
    #emit lctrl 4
    #emit retn
}

#pragma naked
stock __d_sctrl_4(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 4
    #emit retn
}

#pragma naked
stock __d_lctrl_5()
{
    #emit proc
    #emit lctrl 5
    #emit retn
}

#pragma naked
stock __d_sctrl_5(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 5
    #emit retn
}

#pragma naked
stock __d_lctrl_6()
{
    #emit proc
    #emit lctrl 6
    #emit retn
}

#pragma naked
stock __d_sctrl_6(value)
{
    #emit proc
    #emit load.s.pri value
    #emit sctrl 6
    #emit retn
}

stock __d_push(value)
{
    __d_stk -= 4;
    if (__d_stk < __d_hea + 64) return __d_fault(3);
    __d_write(__d_stk, value);
    return 1;
}
stock __d_pop()
{
    new value = __d_read(__d_stk);
    __d_stk += 4;
    return value;
}
stock __d_byte(address, size)
{
    new value = __d_read(address);
    if (size == 1) return value & 0xFF;
    if (size == 2) return value & 0xFFFF;
    return value;
}
stock __d_setbyte(address, value, size)
{
    new mask = size == 1 ? 0xFF : (size == 2 ? 0xFFFF : 0xFFFFFFFF);
    return __d_write(address, (__d_read(address) & ~mask) | (value & mask));
}
stock __d_copy(destination, source, size)
{
    for (new i; i < size; ++i) __d_setbyte(destination + i, __d_byte(source + i, 1), 1);
    return 1;
}
stock __d_compare(a, b, size)
{
    for (new i; i < size; ++i)
    {
        new difference = __d_byte(a + i, 1) - __d_byte(b + i, 1);
        if (difference) return difference;
    }
    return 0;
}
stock __d_fill(address, value, size)
{
    for (new i; i + 4 <= size; i += 4) __d_write(address + i, value);
    return 1;
}

#pragma naked
stock __h_halt(value)
{
    #emit proc
    #emit load.s.pri value
    #emit halt 0
}

stock __d_row_pointer(base, index)
{
    new address = base + index * 4;
    return __d_read(address) + address;
}

native __h_import_0(...) = SendClientMessage;

// Native ABI from showcase.inc. Pointer parameters are DAT-relative byte addresses.
#pragma naked
stock __h_call_SendClientMessage_3(playerid, colour, message)
{
    #emit proc
    #emit load.s.pri message
    #emit const.alt __d_memory_0
    #emit add
    #emit push.pri
    #emit push.s colour
    #emit push.s playerid
    #emit push.c 12
    #emit sysreq.c __h_import_0
    #emit stack 16
    #emit retn
}
