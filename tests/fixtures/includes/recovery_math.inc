#if defined _recovery_math_included
    #endinput
#endif
#define _recovery_math_included

stock Blend(value)
{
    return value * 7 - 5;
}

stock Update(&value)
{
    value += 3;
    return value * 2;
}
