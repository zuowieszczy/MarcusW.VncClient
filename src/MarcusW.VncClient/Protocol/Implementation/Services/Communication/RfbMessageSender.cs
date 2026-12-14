using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using MarcusW.VncClient.Protocol.Implementation.MessageTypes.Outgoing;
using MarcusW.VncClient.Protocol.MessageTypes;
using MarcusW.VncClient.Protocol.Services;
using MarcusW.VncClient.Utils;
using Microsoft.Extensions.Logging;

namespace MarcusW.VncClient.Protocol.Implementation.Services.Communication
{
    /// <summary>
    /// A background thread that sends queued messages and provides methods to add messages to the send queue.
    /// </summary>
    public class RfbMessageSender : BackgroundThread, IRfbMessageSender
    {
        private readonly RfbConnectionContext _context;
        private readonly ProtocolState _state;
        private readonly ILogger<RfbMessageSender> _logger;

        private readonly Channel<QueueItem> _queue = Channel.CreateUnbounded<QueueItem>();

        private volatile bool _disposed;

        // Throttling state
        // Using Environment.TickCount64 for monotonic timing (immune to system clock changes)
        private long _lastFramebufferRequestTicks = 0;
        private readonly object _throttleLock = new object();
        // Lock ordering: always acquire _throttleLock before _timerLock to prevent deadlocks
        private readonly HashSet<Timer> _pendingTimers = new HashSet<Timer>();
        private readonly object _timerLock = new object();

        /// <summary>
        /// Initializes a new instance of the <see cref="RfbMessageSender"/>.
        /// </summary>
        /// <param name="context">The connection context.</param>
        public RfbMessageSender(RfbConnectionContext context) : base("RFB Message Sender")
        {
            _context = context ?? throw new ArgumentNullException(nameof(context));
            _state = context.GetState<ProtocolState>();
            _logger = context.Connection.LoggerFactory.CreateLogger<RfbMessageSender>();

            // Log failure events from background thread base
            // A socket close is expected while the receiver is initiating reconnect.
            Failed += (sender, args) =>
            {
                if (args.Exception is System.IO.IOException || args.Exception is ObjectDisposedException)
                    _logger.LogInformation("Send stream closed; reconnect will be attempted.");
                else
                    _logger.LogWarning(args.Exception, "Send loop failed.");
            };
        }

        /// <inheritdoc />
        public void StartSendLoop()
        {
            _logger.LogDebug("Starting send loop...");
            Start();
        }

        /// <inheritdoc />
        public Task StopSendLoopAsync()
        {
            _logger.LogDebug("Stopping send loop...");
            return StopAndWaitAsync();
        }

        /// <inheritdoc />
        public void EnqueueInitialMessages(CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("Enqueuing initial messages...");

            // Send initial SetEncodings
            Debug.Assert(_context.SupportedEncodingTypes != null, "_context.SupportedEncodingTypes != null");
            EnqueueMessage(new SetEncodingsMessage(_context.SupportedEncodingTypes), cancellationToken);

            // Request full framebuffer update
            EnqueueMessage(new FramebufferUpdateRequestMessage(false, new Rectangle(Position.Origin, _state.RemoteFramebufferSize)), cancellationToken);
        }

        /// <inheritdoc />
        public void EnqueueMessage<TMessageType>(IOutgoingMessage<TMessageType> message, CancellationToken cancellationToken = default)
            where TMessageType : class, IOutgoingMessageType
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));
            if (_disposed)
                throw new ObjectDisposedException(nameof(RfbMessageSender));

            cancellationToken.ThrowIfCancellationRequested();

            TMessageType messageType = GetAndCheckMessageType<TMessageType>();

            // Add message to queue
            if (!_queue.Writer.TryWrite(new QueueItem(message, messageType)))
                throw new ObjectDisposedException(nameof(RfbMessageSender), "The send queue has been completed because the send loop stopped or failed.");
        }

        /// <inheritdoc />
        public void EnqueueFramebufferUpdateRequest(Rectangle rectangle, bool incremental, CancellationToken cancellationToken = default)
        {
            var delay = _context.Connection.Parameters.FramebufferUpdateDelay;
            EnqueueFramebufferUpdateRequestDelayed(rectangle, incremental, delay, cancellationToken);
        }

        /// <inheritdoc />
        public void EnqueueFramebufferUpdateRequestDelayed(Rectangle rectangle, bool incremental, TimeSpan delay, CancellationToken cancellationToken = default)
        {
            if (_disposed)
                return;

            if (delay <= TimeSpan.Zero)
            {
                // No throttling - enqueue immediately
                try
                {
                    EnqueueMessage(new FramebufferUpdateRequestMessage(incremental, rectangle), cancellationToken);
                }
                catch (ObjectDisposedException) { /* Connection closed */ }
                catch (OperationCanceledException) { /* Cancelled */ }
                return;
            }

            // Calculate actual delay needed based on last request time (using monotonic clock)
            TimeSpan actualDelay;
            lock (_throttleLock)
            {
                long currentTicks = Environment.TickCount64;
                long elapsedMs = currentTicks - _lastFramebufferRequestTicks;
                var elapsed = TimeSpan.FromMilliseconds(elapsedMs);
                actualDelay = elapsed >= delay ? TimeSpan.Zero : delay - elapsed;
                _lastFramebufferRequestTicks = currentTicks + (long)actualDelay.TotalMilliseconds;
            }

            if (actualDelay <= TimeSpan.Zero)
            {
                try
                {
                    EnqueueMessage(new FramebufferUpdateRequestMessage(incremental, rectangle), cancellationToken);
                }
                catch (ObjectDisposedException) { /* Connection closed */ }
                catch (OperationCanceledException) { /* Cancelled */ }
            }
            else
            {
                // Use Timer for better lifecycle management than Task.Delay().ContinueWith()
                Timer? timer = null;
                CancellationTokenRegistration? registration = null;

                timer = new Timer(_ =>
                {
                    try
                    {
                        if (!_disposed && !cancellationToken.IsCancellationRequested)
                        {
                            EnqueueMessage(new FramebufferUpdateRequestMessage(incremental, rectangle), cancellationToken);
                        }
                    }
                    catch (ObjectDisposedException) { /* Expected during shutdown */ }
                    catch (OperationCanceledException) { /* Expected when cancelled */ }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Unexpected error in throttled framebuffer request callback");
                    }
                    finally
                    {
                        // Clean up timer and registration
                        CleanupThrottleTimer(timer!, registration);
                    }
                }, null, actualDelay, Timeout.InfiniteTimeSpan);

                // Register cancellation callback to clean up timer if cancellation is requested
                if (cancellationToken.CanBeCanceled)
                {
                    registration = cancellationToken.Register(() => CleanupThrottleTimer(timer!, registration));
                }

                lock (_timerLock)
                {
                    if (!_disposed)
                    {
                        _pendingTimers.Add(timer);
                    }
                    else
                    {
                        CleanupThrottleTimer(timer, registration);
                    }
                }
            }
        }

        /// <summary>
        /// Cleans up a throttle timer and its cancellation registration.
        /// </summary>
        private void CleanupThrottleTimer(Timer timer, CancellationTokenRegistration? registration)
        {
            lock (_timerLock)
            {
                _pendingTimers.Remove(timer);
            }
            timer.Dispose();
            registration?.Dispose();
        }

        /// <inheritdoc />
        public void SendMessageAndWait<TMessageType>(IOutgoingMessage<TMessageType> message, CancellationToken cancellationToken = default)
            where TMessageType : class, IOutgoingMessageType
        {
            // ReSharper disable once AsyncConverter.AsyncWait
            SendMessageAndWaitAsync(message, cancellationToken).Wait(cancellationToken);
        }

        /// <inheritdoc />
        public Task SendMessageAndWaitAsync<TMessageType>(IOutgoingMessage<TMessageType> message, CancellationToken cancellationToken = default)
            where TMessageType : class, IOutgoingMessageType
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));
            if (_disposed)
                throw new ObjectDisposedException(nameof(RfbMessageSender));

            cancellationToken.ThrowIfCancellationRequested();

            TMessageType messageType = GetAndCheckMessageType<TMessageType>();

            // Create a completion source and ensure that completing the task won't block our send-loop.
            var completionSource = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);

            // Add message to queue
            if (!_queue.Writer.TryWrite(new QueueItem(message, messageType, completionSource)))
                throw new ObjectDisposedException(nameof(RfbMessageSender), "The send queue has been completed because the send loop stopped or failed.");

            return completionSource.Task;
        }

        // This method will not catch exceptions so the BackgroundThread base class will receive them,
        // raise a "Failure" and trigger a reconnect.
        protected override async Task ThreadWorker(CancellationToken cancellationToken)
        {
            try
            {
                Debug.Assert(_context.Transport != null, "_context.Transport != null");
                ITransport transport = _context.Transport;

                // Iterate over all queued items (will block if the queue is empty)
                while (await _queue.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    var queueItem = await _queue.Reader.ReadAsync().ConfigureAwait(false);
                    IOutgoingMessage<IOutgoingMessageType> message = queueItem.Message;
                    IOutgoingMessageType messageType = queueItem.MessageType;

                    if (_logger.IsEnabled(LogLevel.Debug))
                    {
                        string? parametersOverview = message.GetParametersOverview();
                        _logger.LogDebug("Sending {messageName} message ({parameters})...", messageType.Name, parametersOverview ?? "no parameters");
                    }

                    try
                    {
                        // Write message to transport stream
                        messageType.WriteToTransport(message, transport, cancellationToken);
                        queueItem.CompletionSource?.SetResult(null);

                        if (message is SetEncodingsMessage && _context.Connection.Parameters.PostSetEncodingsDelay > TimeSpan.Zero)
                            await Task.Delay(_context.Connection.Parameters.PostSetEncodingsDelay, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        // If something went wrong during sending, tell the waiting tasks about it (so for example the GUI doesn't wait forever).
                        queueItem.CompletionSource?.TrySetException(ex);

                        // Send-thread should still fail
                        throw;
                    }
                }
            }
            catch
            {
                // When the loop was canceled or failed, cancel all remaining queue items
                SetQueueCancelled();
                throw;
            }
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                // Cancel all pending throttled timers
                lock (_timerLock)
                {
                    foreach (var timer in _pendingTimers)
                    {
                        timer.Dispose();
                    }
                    _pendingTimers.Clear();
                }

                SetQueueCancelled();
                _queue.Writer.TryComplete();
            }

            _disposed = true;

            base.Dispose(disposing);
        }

        private TMessageType GetAndCheckMessageType<TMessageType>() where TMessageType : class, IOutgoingMessageType
        {
            Debug.Assert(_context.SupportedMessageTypes != null, "_context.SupportedMessageTypes != null");

            TMessageType? messageType = _context.SupportedMessageTypes.OfType<TMessageType>().FirstOrDefault();
            if (messageType == null)
                throw new InvalidOperationException($"Could not find {typeof(TMessageType).Name} in supported message types collection.");

            if (!_state.UsedMessageTypes.Contains(messageType))
                throw new InvalidOperationException($"The message type {messageType.Name} must not be sent before checking for server-side support and marking it as used.");

            return messageType;
        }

        private void SetQueueCancelled()
        {
            while (_queue.Reader.TryRead(out var queueItem))
                queueItem.CompletionSource?.TrySetCanceled();
        }

        private class QueueItem
        {
            public IOutgoingMessage<IOutgoingMessageType> Message { get; }

            public IOutgoingMessageType MessageType { get; }

            public TaskCompletionSource<object?>? CompletionSource { get; }

            public QueueItem(IOutgoingMessage<IOutgoingMessageType> message, IOutgoingMessageType messageType, TaskCompletionSource<object?>? completionSource = null)
            {
                Message = message;
                MessageType = messageType;
                CompletionSource = completionSource;
            }
        }
    }
}

