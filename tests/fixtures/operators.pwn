native Mutate(&value);
native MutateGlobal();

new gValue = 11;
new gCells[4] = {2, 5, 8, 13};

forward Add(value, amount);
public Add(value, amount) { if (amount) value += amount; return value; }
forward Subtract(value, amount);
public Subtract(value, amount) { if (amount) value -= amount; return value; }
forward Multiply(value, amount);
public Multiply(value, amount) { if (amount) value *= amount; return value; }
forward Divide(value, amount);
public Divide(value, amount) { if (amount) value /= amount; return value; }
forward Remainder(value, amount);
public Remainder(value, amount) { if (amount) value %= amount; return value; }
forward Mask(value, amount);
public Mask(value, amount) { if (amount) value &= amount; return value; }
forward Combine(value, amount);
public Combine(value, amount) { if (amount) value |= amount; return value; }
forward Toggle(value, amount);
public Toggle(value, amount) { if (amount) value ^= amount; return value; }
forward ShiftLeft(value, amount);
public ShiftLeft(value, amount) { if (amount) value <<= amount; return value; }
forward ShiftSigned(value, amount);
public ShiftSigned(value, amount) { if (amount) value >>= amount; return value; }
forward ShiftUnsigned(value, amount);
public ShiftUnsigned(value, amount) { if (amount) value >>>= amount; return value; }

forward Compound(value, other);
public Compound(value, other)
{
    new result = value;
    result += other;
    result -= 7;
    result *= 3;
    result /= 2;
    result %= 17;
    result &= 255;
    result |= 16;
    result ^= other;
    result <<= 2;
    result >>= 1;
    result >>>= 1;
    return result;
}

forward Increment(value);
public Increment(value)
{
    ++value;
    ++gValue;
    return value + gValue;
}

forward Decrement(value);
public Decrement(value)
{
    --value;
    --gValue;
    return value + gValue;
}

forward Postfix(value);
public Postfix(value)
{
    new before = value++;
    new after = ++value;
    return before * 1000 + after * 10 + value;
}

forward GlobalSnapshot();
public GlobalSnapshot()
{
    new saved = gValue;
    new result = MutateGlobal();
    gValue = saved + result;
    return gValue;
}

forward AliasedSnapshot(value);
public AliasedSnapshot(value)
{
    new saved = value;
    new result = Mutate(value);
    value = saved + result;
    return value;
}

forward IndexedUpdate(index);
public IndexedUpdate(index)
{
    new before = gCells[index];
    new result = Mutate(index);
    gCells[index % 4] = before + result;
    return gCells[index % 4] + index;
}

forward Grouping(a, b, c);
public Grouping(a, b, c)
{
    new result = (a + b) * c;
    if (a >= b)
    {
        result += a - (b - c);
    }
    else
    {
        result ^= (a | b) & c;
    }
    return result;
}
