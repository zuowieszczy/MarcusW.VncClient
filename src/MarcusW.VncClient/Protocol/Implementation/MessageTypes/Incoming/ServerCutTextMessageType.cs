using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using MarcusW.VncClient.Output;
using MarcusW.VncClient.Protocol.MessageTypes;
using Microsoft.Extensions.Logging;

namespace MarcusW.VncClient.Protocol.Implementation.MessageTypes.Incoming
{
    /// <summary>
    /// A message type for receiving updates about the cut buffer (clipboard) of the server.
    /// </summary>
    public class ServerCutTextMessageType : IIncomingMessageType
    {
        private readonly RfbConnectionContext _context;
        private readonly ILogger<ServerCutTextMessageType> _logger;
        private readonly ProtocolState _state;

        /// <inheritdoc />
        public byte Id => (byte)WellKnownIncomingMessageType.ServerCutText;

        /// <inheritdoc />
        public string Name => "ServerCutText";

        /// <inheritdoc />
        public bool IsStandardMessageType => true;

        /// <summary>
        /// Initializes a new instance of the <see cref="ServerCutTextMessageType"/>.
        /// </summary>
        /// <param name="context">The connection context.</param>
        public ServerCutTextMessageType(RfbConnectionContext context)
        {
            _context = context ?? throw new ArgumentNullException(nameof(context));
            _logger = context.Connection.LoggerFactory.CreateLogger<ServerCutTextMessageType>();
            _state = context.GetState<ProtocolState>();
        }

        /// <inheritdoc />
        public void ReadMessage(ITransport transport, CancellationToken cancellationToken = default)
        {
            if (transport == null)
                throw new ArgumentNullException(nameof(transport));

            cancellationToken.ThrowIfCancellationRequested();

            Stream transportStream = transport.Stream;

            // Read 7 header bytes (first 3 bytes are padding)
            Span<byte> header = stackalloc byte[7];
            transportStream.ReadAll(header, cancellationToken);
            uint textLength = BinaryPrimitives.ReadUInt32BigEndian(header[3..]);

            if (textLength > int.MaxValue)
            {
                throw new UnexpectedDataException($"Invalid ServerCutText length 0x{textLength:X8}; framebuffer stream is desynchronized or the message header is malformed.");
            }

            var skip = false;

            // Is the text too long?
            if (textLength > 256 * 1024)
            {
                _logger.LogWarning("Received cut text is too long ({textLength}). Ignoring...", textLength);
                skip = true;
            }

            // Skip the received bytes when we can't do anything with it anyway.
            IOutputHandler? outputHandler = _context.Connection.OutputHandler;
            if (outputHandler == null && !_logger.IsEnabled(LogLevel.Debug))
                skip = true;

            // Skip?
            if (skip)
            {
                transportStream.SkipAll((int)textLength, cancellationToken);
                return;
            }

            byte[] textBytes = textLength > 0 ? new byte[(int)textLength] : Array.Empty<byte>();
            transportStream.ReadAll(textBytes, cancellationToken);
            string text = Encoding.Latin1.GetString(textBytes);

            _logger.LogDebug("Received server cut text of length {length}.", text.Length);

            outputHandler?.HandleServerClipboardUpdate(text);
        }
    }
}
