#pragma rational Float
native Audit(const row[], &target);
native TouchHeader(address);

new vector[5] = {3, 5, 8, 13, 21};
new grid[3][4] = {{11, 12, 13, 14}, {21, 22, 23, 24}, {31, 32, 33, 34}};
new cube[2][2][5] = {{{1, 2}, {3, 4}}, {{5, 6}, {7, 8}}};
new sparse[3][2][4] = {{{0}, {9}}, {{0}, {0}}, {{0}, {0}}};
new empty[2][3];
new words[2][12] = {"first row", "second row"};
new packed_words[3][3] = {!"first", !"next", !"last"};
new packed_tail[3] = {0x41424344, 0x45005859, 0};
new long_rows[2][100] = {{1000, ...}, {2000, ...}};

forward Arrays(i, j, k);
public Arrays(i, j, k)
{
    grid[i][j] += vector[k];
    cube[i % 2][j % 2][k] += grid[i][j];
    empty[i % 2][j % 3] = cube[i % 2][j % 2][k];
    return cube[i % 2][j % 2][k] + sparse[i][j % 2][k % 4] + empty[i % 2][j % 3];
}

stock SumRow(const row[]) { return row[0] + row[1]; }
forward Rows(i, j);
public Rows(i, j)
{
    new result = Audit(grid[i], vector[j]);
    return result + SumRow(cube[i % 2][j % 2]) + vector[j] + long_rows[i % 2][j];
}

forward Strings(i, j);
public Strings(i, j)
{
    packed_words[i]{j} = 'Z';
    return words[i % 2][j] + packed_words[i]{j} + packed_tail{j};
}

forward PackedTail();
public PackedTail() { return Audit(packed_tail, vector[0]); }

forward HeaderTiming(i);
public HeaderTiming(i)
{
    new pointer, header, result;
    #emit load.s.pri i
    #emit shl.c.pri 2
    #emit const.alt grid
    #emit add
    #emit move.alt
    #emit load.i
    #emit add
    #emit stor.s.pri pointer
    #emit const.pri grid
    #emit stor.s.pri header
    TouchHeader(header + i * 4);
    #emit load.s.pri pointer
    #emit load.i
    #emit stor.s.pri result
    return result;
}

forward RawHeader(i);
public RawHeader(i)
{
    #emit load.s.pri i
    #emit shl.c.pri 2
    #emit const.alt grid
    #emit add
    #emit load.i
    #emit retn
}

forward ConstantHeader();
public ConstantHeader()
{
    new header;
    #emit const.pri grid
    #emit stor.s.pri header
    TouchHeader(header);
    #emit const.pri grid
    #emit load.i
    #emit retn
}

forward DynamicHeader(i, j);
public DynamicHeader(i, j)
{
    new header;
    #emit const.pri grid
    #emit stor.s.pri header
    TouchHeader(header + i * 4);
    return grid[i][j];
}
