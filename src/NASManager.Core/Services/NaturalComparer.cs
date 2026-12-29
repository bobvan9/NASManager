namespace NASManager.Services;

// Digit-aware ordering so file2 sorts before file10, which plain ordinal sorting gets wrong for numbered exports.
public sealed class NaturalComparer : IComparer<string>
{
    public static NaturalComparer Instance { get; } = new();

    public int Compare(string? x, string? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is null) return -1;
        if (y is null) return 1;

        int i = 0, j = 0;
        while (i < x.Length && j < y.Length)
        {
            if (char.IsAsciiDigit(x[i]) && char.IsAsciiDigit(y[j]))
            {
                var startI = i;
                var startJ = j;
                while (i < x.Length && char.IsAsciiDigit(x[i])) i++;
                while (j < y.Length && char.IsAsciiDigit(y[j])) j++;
                var numberX = x.AsSpan(startI, i - startI).TrimStart('0');
                var numberY = y.AsSpan(startJ, j - startJ).TrimStart('0');
                var lengthCompare = numberX.Length.CompareTo(numberY.Length);
                if (lengthCompare != 0) return lengthCompare;
                var numberCompare = numberX.SequenceCompareTo(numberY);
                if (numberCompare != 0) return numberCompare;
                continue;
            }

            var charCompare = char.ToUpperInvariant(x[i]).CompareTo(char.ToUpperInvariant(y[j]));
            if (charCompare != 0) return charCompare;
            i++;
            j++;
        }

        return (x.Length - i).CompareTo(y.Length - j);
    }
}
