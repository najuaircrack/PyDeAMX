#include <showcase>

new gConnections;

public OnPlayerConnect(playerid)
{
    ++gConnections;
    SendClientMessage(playerid, 0x33AAFFFF, "Welcome back.");
    return 1;
}

public CalculateScore(points)
{
    new score = points * 2;
    if (points >= 10)
    {
        score += 25;
    }
    return score;
}
