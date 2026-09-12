native SendClientCheck(playerid, type, memoryAddress, memoryOffset, byteCount);
native PlayerProbe(playerid);
native VehicleProbe(vehicleid);
native ResponseProbe(retndata);
native Mutate(&value);
native Pair(first, second);

stock CheckWrapper(subject, mode, location, skip, count)
{
    return SendClientCheck(subject, mode, location, skip, count);
}

stock AdjustedWrapper(subject, location, offset)
{
    return CheckWrapper(subject, 5, location - offset, 0, 2);
}

stock Middle(subject)
{
    return CheckWrapper(subject, 5, subject % 2 ? 100 : 200, 0, 2);
}

forward Entry(subject);
public Entry(subject) { return Middle(subject); }

forward AdjustedEntry(subject, location);
public AdjustedEntry(subject, location) { return AdjustedWrapper(subject, location, 4); }

stock TwoPlayers(first, second)
{
    new firstResult = PlayerProbe(first);
    return firstResult * 100 + PlayerProbe(second);
}

forward Collision(first, second);
public Collision(first, second) { return TwoPlayers(first, second); }

stock MixedRole(value)
{
    PlayerProbe(value);
    return VehicleProbe(value);
}

forward Ambiguous(subject);
public Ambiguous(subject) { return MixedRole(subject); }

stock Reuse(subject, code)
{
    new scratch = subject;
    Mutate(scratch);
    PlayerProbe(scratch);
    scratch = code;
    Mutate(scratch);
    return ResponseProbe(scratch);
}

forward Known(playerid, retndata);
public Known(playerid, retndata) { return Reuse(playerid, retndata); }

forward Mutation(subject);
public Mutation(subject)
{
    // Pawn captures the second argument before Mutate changes subject.
    return Pair(Mutate(subject), subject);
}

forward LocalMutation(subject);
public LocalMutation(subject)
{
    new saved = subject;
    new result = Pair(Mutate(saved), saved);
    return result + saved;
}
