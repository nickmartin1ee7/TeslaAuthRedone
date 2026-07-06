namespace TeslaAuthRedone;

public readonly struct HTime
{
    private readonly TimeSpan _value;

    public HTime(TimeSpan value) => _value = value;

    public static implicit operator HTime(TimeSpan value) => new(value);

    public override string ToString()
    {
        var totalSeconds = (long)_value.TotalSeconds;
        if (totalSeconds <= 0)
            return "less than a minute";

        var parts = new List<string>();

        var days = totalSeconds / 86400;
        if (days > 0)
        {
            parts.Add(days == 1 ? "1 day" : $"{days} days");
            totalSeconds %= 86400;
        }

        var hours = totalSeconds / 3600;
        if (hours > 0)
        {
            parts.Add(hours == 1 ? "1 hour" : $"{hours} hours");
            totalSeconds %= 3600;
        }

        var minutes = totalSeconds / 60;
        if (minutes > 0)
        {
            parts.Add(minutes == 1 ? "1 minute" : $"{minutes} minutes");
        }

        if (parts.Count == 0)
            return "less than a minute";

        return string.Join(" ", parts);
    }
}
