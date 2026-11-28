using System.IO;
using MarcusW.VncClient.Protocol;
using MarcusW.VncClient.Protocol.Implementation.MessageTypes.Outgoing;
using MarcusW.VncClient.Protocol.MessageTypes;
using Xunit;

namespace MarcusW.VncClient.Tests.Protocol.Implementation.MessageTypes.Outgoing
{
    public class ClientCutTextMessageTypeTests
    {
        [Fact]
        public void WriteToTransport_WritesRfbHeaderAndLatin1Text()
        {
            using var stream = new MemoryStream();
            using var transport = new MemoryTransport(stream);

            new ClientCutTextMessageType().WriteToTransport(new ClientCutTextMessage("caf\u00e9"), transport);

            Assert.Equal(new byte[]
            {
                (byte)WellKnownOutgoingMessageType.ClientCutText,
                0, 0, 0,
                0, 0, 0, 4,
                (byte)'c', (byte)'a', (byte)'f', 0xe9
            }, stream.ToArray());
        }

        private sealed class MemoryTransport : ITransport
        {
            public Stream Stream { get; }

            public bool IsEncrypted => false;

            public MemoryTransport(Stream stream)
            {
                Stream = stream;
            }

            public void Dispose() => Stream.Dispose();
        }
    }
}
