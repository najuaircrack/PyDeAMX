#pragma rational Float
native Probe(const text[], &result, ...);
native DefaultProbe(value = 5, const text[] = "");
native Float:AddFloat(Float:a, Float:b);
new values[4] = {4, 8, 12, 16};
new persistent;

forward Arithmetic(a, b);
public Arithmetic(a, b) { return (a - b) * 3 + (a / b); }
forward Branch(value);
public Branch(value)
{
    new sum;
    for (new i = 0; i < value; ++i) sum += values[i % 4];
    switch (value) { case 0, 2: return sum + 10; case 3: return sum + 20; }
    return sum;
}
forward NativeAndRefs(value);
public NativeAndRefs(value)
{
    new result;
    new status = Probe("https://test/a,b", result, value);
    return status + result;
}
forward Defaults();
public Defaults() { DefaultProbe(); return DefaultProbe(9, "again"); }
forward Floats();
public Floats() { return _:AddFloat(1.25, -2.5); }
forward Packed();
public Packed() { new text[4] = !"ABCD"; text{1} = 'Z'; return text{1} + text{2}; }
forward Shift(value, count);
public Shift(value, count) { return (value >> count) ^ (value >>> count) ^ (value << count); }
forward Nested(value);
public Nested(value)
{
    new sum;
    for (new i = 0; i < value; ++i) {
        if (i == 2) continue;
        for (new j = 0; j < 4; ++j) {
            if (j == 3) break;
            sum += i * 10 + j;
        }
        if (sum > 500) break;
    }
    return sum;
}
forward Diamond(a, b);
public Diamond(a, b)
{
    return (a ? 4 : 8) + (b ? 1 : 2) + ((a && b) || (a == 2));
}
stock Bump(&value) { value += 3; persistent += value; return persistent; }
forward EvaluationOrder(value);
public EvaluationOrder(value)
{
    new x = value;
    new before = persistent;
    new result = Bump(x) + Bump(x);
    return result + x * 100 + before * 10000;
}
forward DoWhile(value);
public DoWhile(value)
{
    new count;
    do { ++count; --value; } while (value > 0);
    return count;
}
forward SwitchLoop(value);
public SwitchLoop(value)
{
    new total;
    for (new i; i < value; ++i) {
        switch (i % 4) {
            case 0, 1: total += 10;
            case 2: { if (i > 6) return total; total += 2; }
            default: total += 4;
        }
    }
    return total;
}
forward WasteDeAMXersTime();
public WasteDeAMXersTime()
{
    new b;
    #emit load.pri b
    #emit stor.pri b
}
