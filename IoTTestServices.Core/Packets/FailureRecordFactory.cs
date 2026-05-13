using System.Net;
using System.Text;

namespace IoTTestServices.Core.Packets;

/// <summary>Builds <see cref="FailureRecord"/> instances with the full exception chain in detail.</summary>
public static class FailureRecordFactory
{
    public static FailureRecord FromException(
        string serviceName,
        TransportProtocol protocol,
        EndPoint? remoteEndpoint,
        string stage,
        Exception exception,
        long? runId = null) => new()
    {
        TimestampUtc = DateTime.UtcNow,
        ServiceName = serviceName,
        Protocol = protocol,
        RemoteEndpoint = remoteEndpoint?.ToString() ?? string.Empty,
        Stage = stage,
        Error = exception.Message,
        ExceptionType = exception.GetType().Name,
        InnerExceptionType = exception.InnerException?.GetType().Name,
        Detail = BuildDetail(exception),
        RunId = runId
    };

    public static FailureRecord FromMessage(
        string serviceName,
        TransportProtocol protocol,
        EndPoint? remoteEndpoint,
        string stage,
        string message,
        string? detail = null,
        long? runId = null) => new()
    {
        TimestampUtc = DateTime.UtcNow,
        ServiceName = serviceName,
        Protocol = protocol,
        RemoteEndpoint = remoteEndpoint?.ToString() ?? string.Empty,
        Stage = stage,
        Error = message,
        Detail = detail,
        RunId = runId
    };

    private static string BuildDetail(Exception exception)
    {
        var sb = new StringBuilder();
        var current = exception;
        while (current is not null)
        {
            sb.Append(current.GetType().Name)
              .Append(": ")
              .AppendLine(current.Message);
            current = current.InnerException;
        }

        sb.AppendLine("StackTrace:");
        sb.AppendLine(exception.ToString());
        return sb.ToString();
    }
}
