// Public, synthetic regression sample for the DeAMX Python decompiler.
// Compile: qawno/pawncc.exe test.pwn -iinclude -otest.amx -d0 -O2
// Recover: python -m amx_decompiler test.amx -I include -o artifacts/test-stripped.pwn --compiler qawno/pawncc.exe
#include <open.mp>

new gPlayerScores[MAX_PLAYERS];
new gPlayerTimers[MAX_PLAYERS];
new gGrid[3][4] = {{1, 2, 3, 4}, {10, 20, 30, 40}, {100, 200, 300, 400}};
new gWords[2][12] = {"alpha", "bravo"};
new gTotal;

stock RunClientCheck(subject, action, address, offset, size)
{
    if (!IsPlayerConnected(subject)) return 0;
    return _:SendClientCheck(subject, action, address, offset, size);
}

stock RandomClientCheck(subject)
{
    new address;
    if (random(2)) address = 0x400000 + random(100);
    else address = 0x500000 - random(100);
    return RunClientCheck(subject, 5, address, 0, 2);
}

public OnGameModeInit()
{
    print("DeAMX regression sample");
    return 1;
}

public OnPlayerConnect(playerid)
{
    gPlayerScores[playerid] = 0;
    gPlayerTimers[playerid] = _:SetTimerEx("DelayedCheck", 50, false, "i", playerid);
    SendClientMessage(playerid, 0x33AAFFFF, "Testing recovered Pawn");
    return RandomClientCheck(playerid);
}

public OnPlayerDisconnect(playerid, reason)
{
    #pragma unused reason
    KillTimer(gPlayerTimers[playerid]);
    gPlayerTimers[playerid] = 0;
    return 1;
}

public OnClientCheckResponse(playerid, actionid, memaddr, retndata)
{
    if (actionid == 5 && memaddr != 0)
    {
        gPlayerScores[playerid] += retndata;
        gTotal += retndata;
    }
    return gPlayerScores[playerid];
}

// Its argument name must be inferred from SetTimerEx in a stripped build.
forward DelayedCheck(subject);
public DelayedCheck(subject) { return gPlayerScores[subject] + 7; }

forward SampleControl(limit, mode);
public SampleControl(limit, mode)
{
    new total;
    for (new i; i < limit; ++i)
    {
        if (i == 2) continue;
        if (i > 12) break;
        switch (mode)
        {
            case 0: total += i;
            case 1, 2: total += i * 2;
            default: total -= i;
        }
    }
    do { ++total; } while (total < 0);
    return total;
}

forward SampleArrays(row, column);
public SampleArrays(row, column)
{
    gGrid[row][column] += row + column;
    return gGrid[row][column] + gWords[row % 2][column];
}

stock Bump(&value)
{
    value += 7;
    gTotal += value;
    return value;
}

stock Combine(first, second) { return first * 1000 + second; }

forward SampleMutation(value);
public SampleMutation(value)
{
    // Arguments are evaluated right-to-left: second captures the OLD value.
    return Combine(Bump(value), value);
}

forward SampleSnapshot(value);
public SampleSnapshot(value)
{
    new copy = value;
    new before = gTotal;
    new result = Bump(copy) + Bump(copy);
    return result + copy * 100 + before * 10000;
}

forward SamplePacked(index);
public SamplePacked(index)
{
    new text[3] = !"ABCD";
    text{1} = 'Z';
    return text{index};
}

// Fault recovery must keep earlier effects and the successful branch.
forward SampleFault(mode);
public SampleFault(mode)
{
    if (mode == 0) return ++gTotal;
    gTotal += 11;
    print("before memory fault");
    new marker;
    if (mode == 1)
    {
        #emit load.pri marker
    }
    else
    {
        #emit stor.pri marker
    }
    // Neither invalid absolute access can reach this write.
    gTotal += 1000;
    return gTotal;
}

// Intentional malformed absolute access: recovery must preserve its fault.
forward WasteDeAMXersTime();
public WasteDeAMXersTime()
{
    new b;
    #emit load.pri b
    #emit stor.pri b
}
