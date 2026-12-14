using System;
using System.ComponentModel;
using System.Reactive;
using System.Reactive.Disposables;
using System.Reactive.Linq;
using Avalonia;
using Avalonia.Threading;
using MarcusW.VncClient.Output;
using MarcusW.VncClient.Protocol.Implementation.MessageTypes.Outgoing;

namespace MarcusW.VncClient.Avalonia
{
    /// <summary>
    /// Displays a remote screen using the RFB protocol.
    /// </summary>
    public partial class VncView : RfbRenderTarget, IOutputHandler
    {
        /// <summary>
        /// Defines the <see cref="Connection"/> property.
        /// </summary>
        public static readonly DirectProperty<VncView, RfbConnection?> ConnectionProperty = AvaloniaProperty.RegisterDirect<VncView, RfbConnection?>(nameof(Connection), o => o.Connection, (o, v) => o.Connection = v);

        /// <summary>
        /// Defines the <see cref="ViewOnly"/> property.
        /// </summary>
        public static readonly DirectProperty<VncView, bool> ViewOnlyProperty = AvaloniaProperty.RegisterDirect<VncView, bool>(nameof(ViewOnly), o => o.ViewOnly, (o, v) => o.ViewOnly = v);

        private RfbConnection? _connection;
        private bool _viewOnly;

        // Disposable for cleaning up after connection detaches
        private CompositeDisposable _connectionDetachDisposable = new CompositeDisposable();

        /// <summary>
        /// Initializes static members of the <see cref="VncView"/> class.
        /// </summary>
        static VncView()
        {
            // Make the view focusable to receive key input events.
            FocusableProperty.OverrideDefaultValue(typeof(VncView), true);
        }

        /// <summary>
        /// Gets or sets the connection that is shown in this VNC view.
        /// </summary>
        /// <remarks>
        /// Interactions with this <see cref="VncView"/> will be forwarded to the selected <see cref="RfbConnection"/>.
        /// In case this property is set to <see langword="null"/>, no connection will be attached to this view.
        /// </remarks>
        public RfbConnection? Connection
        {
            get => _connection;
            set
            {
                // Detach view from previous connection
                if (_connection != null)
                {
                    if (ReferenceEquals(_connection.RenderTarget, this))
                        _connection.RenderTarget = null;
                    if (ReferenceEquals(_connection.OutputHandler, this))
                        _connection.OutputHandler = null;
                }

                _connectionDetachDisposable.Dispose();
                ClearFramebuffer();

                // Clear key input state
                ResetKeyPresses();

                // Attach view to new connection
                if (value != null)
                {
                    _connectionDetachDisposable = new CompositeDisposable();

                    value.RenderTarget = this;
                    value.OutputHandler = this;

                    // Make sure the connection is resized to fit the view, if enabled
                    // Dispatch this to make sure the Connection property has been updated
                    Dispatcher.UIThread.Post(SendInitialSizeUpdate);
                }

                SetAndRaise(ConnectionProperty, ref _connection, value);

                // Do a force fullscreen refresh every time the connection state changes or new connection is established
                if (_connection != null)
                {
                    _connectionDetachDisposable.Add(
                        Observable.FromEventPattern<PropertyChangedEventHandler, PropertyChangedEventArgs>(handler => _connection.PropertyChanged += handler, handler => _connection.PropertyChanged -= handler)
                            .Where(x => x.EventArgs.PropertyName == nameof(_connection.ConnectionState))
                            .Select(_ => Unit.Default)
                            .StartWith(Unit.Default)
                            .Subscribe(_ =>
                            {
                                if (_connection?.ConnectionState == ConnectionState.Connected)
                                    ForceFullscreenUpdate();
                                else
                                    Dispatcher.UIThread.Post(ClearFramebuffer);
                            })
                    );
                }
            }
        }

        /// <summary>
        /// Gets or sets the view only mode
        /// </summary>
        /// <remarks>
        /// This setting only affects input handled by this <see cref="VncView"/>.
        /// It does not prevent calls made directly on <see cref="Connection"/>; callers must enforce
        /// view-only behavior themselves when using the <see cref="RfbConnection"/> directly.
        /// </remarks>
        public bool ViewOnly
        {
            get => _viewOnly;
            set
            {
                SetAndRaise(ViewOnlyProperty, ref _viewOnly, value);
                if (_viewOnly)
                    ResetKeyPresses();
            }
        }

        public VncView()
        {
            InitSizing();
        }

        /// <inheritdoc />
        public virtual void RingBell()
        {
            // Ring the system bell
            Console.Beep();
        }

        /// <inheritdoc />
        public virtual void HandleServerClipboardUpdate(string text)
        {
            if (ViewOnly)
                return;

            Dispatcher.UIThread.Post(async () =>
            {
                try
                {
                    var clipboard = Clipboard.Get();
                    if (clipboard == null)
                    {
                        Console.WriteLine("Failed to update local clipboard: Clipboard service is unavailable.");
                        return;
                    }

                    await clipboard.SetTextAsync(text).ConfigureAwait(true);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to update local clipboard: {ex}");
                }
            });
        }

        public void ForceFullscreenUpdate()
        {
            if (_connection == null || _connection.ConnectionState != ConnectionState.Connected)
                return;

            try
            {
                var fullScreenRect = new Rectangle(Position.Origin, _connection.RemoteFramebufferSize);
                var updateRequest = new FramebufferUpdateRequestMessage(false, fullScreenRect);
                _connection.EnqueueMessage(updateRequest);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to request framebuffer update: {ex.Message}");
            }
        }
    }
}
