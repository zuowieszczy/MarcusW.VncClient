using System;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Reactive;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using AvaloniaVncClient.Services;
using MarcusW.VncClient;
using MarcusW.VncClient.Protocol.Implementation;
using MarcusW.VncClient.Protocol.Implementation.Services.Transports;
using MarcusW.VncClient.Rendering;
using ReactiveUI;
using Splat;

namespace AvaloniaVncClient.ViewModels
{
    public class MainWindowViewModel : ViewModelBase
    {
        private readonly ConnectionManager _connectionManager;

        private string _host = "192.168.56.101";
        private int _port = 5900;
        private RfbConnection? _rfbConnection;
        private string? _errorMessage;

        private readonly ObservableAsPropertyHelper<bool> _parametersValidProperty;

        public InteractiveAuthenticationHandler InteractiveAuthenticationHandler { get; }

        public bool IsTightAvailable => DefaultImplementation.IsTightAvailable;

        public string Host
        {
            get => _host;
            set => this.RaiseAndSetIfChanged(ref _host, value);
        }

        public int Port
        {
            get => _port;
            set => this.RaiseAndSetIfChanged(ref _port, value);
        }

        // TODO: Add a way to close existing connections. Maybe a list of multiple connections (shown as tabs)?
        public RfbConnection? RfbConnection
        {
            get => _rfbConnection;
            private set
            {
                if (ReferenceEquals(_rfbConnection, value))
                    return;

                if (_rfbConnection != null)
                    _rfbConnection.PropertyChanged -= RfbConnectionPropertyChanged;

                this.RaiseAndSetIfChanged(ref _rfbConnection, value);

                if (_rfbConnection != null)
                    _rfbConnection.PropertyChanged += RfbConnectionPropertyChanged;

                this.RaiseAndSetIfChanged(ref _connectionActionText, string.Empty);
                this.RaisePropertyChanged(nameof(ConnectionButtonText));
                this.RaisePropertyChanged(nameof(ConnectionButtonEnabled));
            }
        }

        public string ConnectionButtonText
        {
            get
            {
                if (_isConnectionActionExecuting)
                    return _connectionActionText;

                return RfbConnection?.ConnectionState switch
                {
                    null => "Connect",
                    ConnectionState.Connected => "Connected",
                    ConnectionState.Uninitialized => "Connecting...",
                    ConnectionState.Interrupted => "Interrupted",
                    ConnectionState.Reconnecting => "Reconnecting...",
                    ConnectionState.ReconnectFailed => "Reconnect",
                    ConnectionState.Closed => "Connect",
                    _ => "Connect"
                };
            }
        }

        public bool ConnectionButtonEnabled
        {
            get
            {
                if (_isConnectionActionExecuting)
                    return _connectCts != null;

                return RfbConnection?.ConnectionState switch
                {
                    null => ParametersValid,
                    ConnectionState.Connected => true,
                    ConnectionState.Interrupted => false,
                    ConnectionState.Reconnecting => false,
                    ConnectionState.ReconnectFailed => true,
                    ConnectionState.Closed => true,
                    ConnectionState.Uninitialized => false,
                    _ => false
                };
            }
        }

        public string? ErrorMessage
        {
            get => _errorMessage;
            set => this.RaiseAndSetIfChanged(ref _errorMessage, value);
        }

        public ReactiveCommand<Unit, Unit> ConnectCommand { get; }

        public bool ParametersValid => _parametersValidProperty.Value;

        private bool _isConnectionActionExecuting;
        private string _connectionActionText = string.Empty;

        private CancellationTokenSource? _connectCts;

        public bool IsConnectionActionExecuting
        {
            get => _isConnectionActionExecuting;
            private set
            {
                if (_isConnectionActionExecuting == value)
                    return;

                this.RaiseAndSetIfChanged(ref _isConnectionActionExecuting, value);
                this.RaisePropertyChanged(nameof(ConnectionButtonText));
                this.RaisePropertyChanged(nameof(ConnectionButtonEnabled));
            }
        }

        public MainWindowViewModel(ConnectionManager? connectionManager = null, InteractiveAuthenticationHandler? interactiveAuthenticationHandler = null)
        {
            _connectionManager = connectionManager ?? Locator.Current.GetService<ConnectionManager>() ?? throw new ArgumentNullException(nameof(connectionManager));
            InteractiveAuthenticationHandler = interactiveAuthenticationHandler ?? Locator.Current.GetService<InteractiveAuthenticationHandler>()
                ?? throw new ArgumentNullException(nameof(interactiveAuthenticationHandler));

            IObservable<bool> parametersValid = this.WhenAnyValue(vm => vm.Host, vm => vm.Port, (host, port) => {
                // Is it an IP Address or a valid DNS/hostname?
                if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
                    return false;

                // Is the port valid?
                return port >= 0 && port <= 65535;
            });
            _parametersValidProperty = parametersValid.ToProperty(this, nameof(ParametersValid));

            IObservable<bool> connectionActionCanExecute = this.WhenAnyValue(
                vm => vm.RfbConnection,
                vm => vm.ParametersValid,
                vm => vm.IsConnectionActionExecuting,
                (connection, parametersValid, actionExecuting) =>
                {
                    if (actionExecuting)
                        return _connectCts != null;

                    if (_connectCts != null)
                        return true;

                    if (connection == null)
                        return parametersValid;

                    return connection.ConnectionState switch
                    {
                        ConnectionState.Connected => true,
                        ConnectionState.ReconnectFailed => true,
                        ConnectionState.Closed => true,
                        _ => false
                    };
                });

            ConnectCommand = ReactiveCommand.CreateFromTask(ConnectionActionAsync, connectionActionCanExecute);
        }

        private async Task ConnectionActionAsync(CancellationToken cancellationToken = default)
        {
            if (_connectCts != null)
            {
                _connectCts.Cancel();
                return;
            }

            RfbConnection? connection = RfbConnection;

            if (connection == null || connection.ConnectionState == ConnectionState.Closed)
            {
                _ = ConnectAsync(cancellationToken);
                return;
            }

            if (connection.ConnectionState == ConnectionState.Connected)
            {
                await CloseAsync(connection).ConfigureAwait(true);
                return;
            }

            if (connection.ConnectionState == ConnectionState.ReconnectFailed)
            {
                await ForceReconnectAsync(connection).ConfigureAwait(true);
            }
        }

        private async Task ConnectAsync(CancellationToken cancellationToken)
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _connectCts = connectCts;

            try
            {
                _connectionActionText = "Connecting... (press to abort)";
                IsConnectionActionExecuting = true;
                this.RaisePropertyChanged(nameof(ConnectionButtonText));
                this.RaisePropertyChanged(nameof(ConnectionButtonEnabled));

                var parameters = new ConnectParameters {
                    TransportParameters = new TcpTransportParameters {
                        Host = Host,
                        Port = Port
                    }
                };

                RfbConnection = await _connectionManager.ConnectAsync(parameters, connectCts.Token).ConfigureAwait(true);
            }
            catch (OperationCanceledException) when (connectCts.IsCancellationRequested)
            {
                ErrorMessage = "Connection attempt canceled.";
            }
            catch (Exception exception)
            {
                ErrorMessage = exception.Message;
            }
            finally
            {
                _connectCts = null;
                _connectionActionText = string.Empty;
                IsConnectionActionExecuting = false;
                this.RaisePropertyChanged(nameof(IsConnectionActionExecuting));
            }
        }

        private async Task CloseAsync(RfbConnection connection)
        {
            try
            {
                IsConnectionActionExecuting = true;
                _connectionActionText = "Closing...";
                this.RaisePropertyChanged(nameof(ConnectionButtonText));

                await connection.CloseAsync().ConfigureAwait(true);

                RfbConnection = null;

                // Allow the binding to detach VncView while the connection is still usable.
                await Dispatcher.UIThread.InvokeAsync(() => { }).GetTask().ConfigureAwait(true);
                connection.Dispose();
                ErrorMessage = null;
            }
            catch (Exception exception)
            {
                ErrorMessage = exception.Message;
            }
            finally
            {
                _connectionActionText = string.Empty;
                IsConnectionActionExecuting = false;
            }
        }

        private async Task ForceReconnectAsync(RfbConnection connection)
        {
            try
            {
                IsConnectionActionExecuting = true;
                _connectionActionText = "Reconnecting...";
                this.RaisePropertyChanged(nameof(ConnectionButtonText));

                await connection.ForceReconnectAsync().ConfigureAwait(true);
                ErrorMessage = null;
            }
            catch (Exception exception)
            {
                ErrorMessage = exception.Message;
            }
            finally
            {
                _connectionActionText = string.Empty;
                IsConnectionActionExecuting = false;
            }
        }

        private void RfbConnectionPropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(RfbConnection.ConnectionState))
            {
                if (sender is RfbConnection connection &&
                    (connection.ConnectionState == ConnectionState.Connected || connection.ConnectionState == ConnectionState.Reconnecting))
                {
                    ErrorMessage = null;
                }
            }
        }
    }
}
