// DeAMX Python: executable expressions and structured control flow.
// Input: showcase.amx; SHA-256: 365d1840d0c652b37f8ee99bddd641319dbd67cb50cc979c8da48a680939b3f2
// Names come from surviving debug/include metadata, otherwise stable generated names.
// Raw memory operations remain explicit where source-level array shapes are not proven.
#pragma option -d0
#pragma option -O0
#pragma rational Float
#pragma tabsize 4
#pragma dynamic 32768

#include <showcase>

#include "showcase.runtime.inc"

public OnPlayerConnect(playerid)
{
    __d_keep_memory();
    return __h_OnPlayerConnect_8(playerid);
}

public CalculateScore(points)
{
    __d_keep_memory();
    return __h_CalculateScore_40(points);
}

// OnPlayerConnect; original code 0x8..0x40.
stock __h_OnPlayerConnect_8(playerid)
{
    ++__d_memory_0[0];
    SendClientMessage(playerid, 0x33AAFFFF, __d_string_4);
    return 1;
}

// CalculateScore; original code 0x40..0xA8.
stock __h_CalculateScore_40(points)
{
    new local_1;
    local_1 = points * 2;
    if (points >= 10)
    {
        local_1 += 25;
    }
    return local_1;
}
