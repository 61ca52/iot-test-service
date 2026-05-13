using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Core.Logging;

/// <summary>
/// Console formatter that condenses the category to the class name split on
/// CamelCase and uppercased. "IoTTestServices.Echo.Dtls.DtlsEchoService" becomes
/// "DTLS.ECHO.SERVICE", line: <c>2026-04-26T10:00:00.123Z info: DTLS.ECHO.SERVICE[0] message</c>.
/// </summary>
public sealed class TruncatedCategoryConsoleFormatter : ConsoleFormatter
{
    public const string FormatterName = "TruncatedCategory";

    public TruncatedCategoryConsoleFormatter(IOptionsMonitor<ConsoleFormatterOptions> options)
        : base(FormatterName)
    {
        _ = options;
    }

    public override void Write<TState>(
        in LogEntry<TState> logEntry,
        IExternalScopeProvider? scopeProvider,
        TextWriter textWriter)
    {
        var timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
        var level = GetLogLevelString(logEntry.LogLevel);
        var category = TruncateCategory(logEntry.Category);
        var eventId = logEntry.EventId.Id;
        var message = logEntry.Formatter(logEntry.State, logEntry.Exception);

        textWriter.Write(timestamp);
        textWriter.Write(' ');
        textWriter.Write(level);
        textWriter.Write(": ");
        textWriter.Write(category);
        textWriter.Write('[');
        textWriter.Write(eventId);
        textWriter.Write("] ");
        textWriter.WriteLine(message);

        if (logEntry.Exception != null)
        {
            textWriter.WriteLine(logEntry.Exception.ToString());
        }
    }

    private static string TruncateCategory(string category)
    {
        if (string.IsNullOrEmpty(category))
            return category;

        var lastDot = category.LastIndexOf('.');
        var className = lastDot >= 0 ? category[(lastDot + 1)..] : category;

        var parts = SplitCamelCase(className);
        if (parts.Length == 0)
            return className.ToUpperInvariant();

        return string.Join(".", parts.Select(p => p.ToUpperInvariant()));
    }

    // "DtlsEchoService" -> ["Dtls", "Echo", "Service"]
    private static string[] SplitCamelCase(string input)
    {
        if (string.IsNullOrEmpty(input))
            return Array.Empty<string>();

        var parts = new List<string>();
        var currentPart = new StringBuilder();

        for (var i = 0; i < input.Length; i++)
        {
            var c = input[i];

            // new word: uppercase run followed by a lowercase letter
            if (char.IsUpper(c) && currentPart.Length > 0)
            {
                var isStartOfNewWord = i + 1 >= input.Length || char.IsLower(input[i + 1]);
                if (isStartOfNewWord)
                {
                    parts.Add(currentPart.ToString());
                    currentPart.Clear();
                }
            }

            currentPart.Append(c);
        }

        if (currentPart.Length > 0)
            parts.Add(currentPart.ToString());

        return parts.ToArray();
    }

    private static string GetLogLevelString(LogLevel level) => level switch
    {
        LogLevel.Trace => "trce",
        LogLevel.Debug => "dbug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "fail",
        LogLevel.Critical => "crit",
        _ => level.ToString().ToLowerInvariant()
    };
}
