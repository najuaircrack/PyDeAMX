native SendClientCheck(playerid, type, memoryAddress, memoryOffset, byteCount);
native CounterProbe(value);
native ColourProbe(color);
native Mutate(&value);

stock CheckAddress(subject, location)
{
    return SendClientCheck(subject, 5, location, 0, 2);
}

stock ChooseAddress(subject, side)
{
    new location;
    if (side) location = 0x400000 + CounterProbe(100);
    else location = 0x500000 - CounterProbe(100);
    return CheckAddress(subject, location);
}

forward AddressLiteral(subject, side);
public AddressLiteral(subject, side) { return ChooseAddress(subject, side); }

forward DirectLiteral(subject);
public DirectLiteral(subject)
{
    // A large counter stays decimal even beside a hexadecimal address.
    CheckAddress(subject, 0xF0400000);
    SendClientCheck(subject, 5, 0x400000, 0, 2);
    return CounterProbe(0x400000);
}

forward PhiLiteral(subject, side);
public PhiLiteral(subject, side)
{
    return CheckAddress(subject, side ? 0xF0000000 : 0x400000);
}

forward ColourLiteral(side);
public ColourLiteral(side)
{
    new color = side ? 0x33AAFFFF : 0xFF000000;
    return ColourProbe(color);
}

forward SnapshotBarrier(value);
public SnapshotBarrier(value)
{
    new saved = value;
    value += 7;
    return saved * 1000 + value;
}

forward BranchSnapshot(value, side);
public BranchSnapshot(value, side)
{
    new saved = value;
    if (side) value += 7;
    else value -= 3;
    return saved * 1000 + value;
}

forward AliasSnapshot(value);
public AliasSnapshot(value)
{
    new other = value;
    new saved = other;
    Mutate(other);
    return saved * 1000 + other;
}
