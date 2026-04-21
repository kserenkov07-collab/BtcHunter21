using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using Newtonsoft.Json.Linq;

namespace BtcHunterApp
{
    public partial class MainWindow : Window
    {
        // ---------- Импорт функций из CoreLib.dll ----------
        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void GenerateMnemonic(StringBuilder buffer, int bufferSize);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool OpenDatabase(string dbPath);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool IsAddressTarget(string address);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void AddTarget(string address, string chain, double balance);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int GetTargetCount();

        // ---------- Импорт для Hunter ----------
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate void FoundCallback(string mnemonic, string address, string privateKey);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool StartHunter(string dbPath, int threadCount, int addressTypesMask);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void StopHunter();

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void SetFoundCallback(FoundCallback cb);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern ulong GetHunterCheckedCount();

        private static readonly HttpClient httpClient = new HttpClient();
        private FoundCallback foundCallback;
        private DispatcherTimer hunterTimer;

        public MainWindow()
        {
            InitializeComponent();
            foundCallback = OnFoundSeed;
            SetFoundCallback(foundCallback);

            hunterTimer = new DispatcherTimer();
            hunterTimer.Interval = TimeSpan.FromMilliseconds(500);
            hunterTimer.Tick += UpdateHunterStats;
        }

        // ---------- Вкладка Test ----------
        private void GenerateButton_Click(object sender, RoutedEventArgs e)
        {
            const int bufferSize = 1024;
            StringBuilder sb = new StringBuilder(bufferSize);
            GenerateMnemonic(sb, bufferSize);
            ResultTextBox.Text = sb.ToString();
        }

        private void OpenDbButton_Click(object sender, RoutedEventArgs e)
        {
            string path = DbPathTextBox.Text;
            if (OpenDatabase(path))
            {
                int count = GetTargetCount();
                DbStatusText.Text = $"DB opened. Records: {count}";
                MessageBox.Show($"Database opened. Records: {count}");
            }
            else
            {
                DbStatusText.Text = "Failed to open DB.";
                MessageBox.Show("Failed to open database.");
            }
        }

        private void AddTestAddress_Click(object sender, RoutedEventArgs e)
        {
            AddTarget("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "BTC", 68.5);
            int count = GetTargetCount();
            DbStatusText.Text = $"DB opened. Records: {count}";
            MessageBox.Show("Added Satoshi's address.");
        }

        private void CheckAddress_Click(object sender, RoutedEventArgs e)
        {
            bool exists = IsAddressTarget("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
            MessageBox.Show("Address exists: " + exists);
        }

        // ---------- Вкладка Scanner ----------
        private async void StartScanButton_Click(object sender, RoutedEventArgs e)
        {
            string startAddress = StartAddressTextBox.Text.Trim();
            if (string.IsNullOrEmpty(startAddress))
            {
                MessageBox.Show("Введите стартовый адрес.");
                return;
            }

            if (!int.TryParse(DepthTextBox.Text, out int depth) || depth < 1 || depth > 5)
            {
                MessageBox.Show("Глубина должна быть от 1 до 5.");
                return;
            }

            if (GetTargetCount() == 0 && !OpenDatabase("targets.db"))
            {
                var result = MessageBox.Show("База данных не открыта. Открыть targets.db?", "БД", MessageBoxButton.YesNo);
                if (result == MessageBoxResult.Yes)
                {
                    if (!OpenDatabase("targets.db"))
                    {
                        MessageBox.Show("Не удалось открыть БД.");
                        return;
                    }
                }
                else return;
            }

            ScanLogTextBox.Text = $"Начинаем сканирование с {startAddress}, глубина {depth}...\r\n";
            var scanner = new BlockchainScanner();
            scanner.LogMessage += (msg) => Dispatcher.Invoke(() => ScanLogTextBox.AppendText(msg + "\r\n"));
            scanner.AddressFound += (addr, balance) =>
            {
                Dispatcher.Invoke(() =>
                {
                    AddTarget(addr, "BTC", balance);
                    ScanLogTextBox.AppendText($"Найден и сохранён адрес: {addr} (баланс: {balance} BTC)\r\n");
                });
            };

            try
            {
                await scanner.ScanFromAddress(startAddress, depth);
                ScanLogTextBox.AppendText("Сканирование завершено.\r\n");
            }
            catch (Exception ex)
            {
                ScanLogTextBox.AppendText($"Ошибка: {ex.Message}\r\n");
            }
        }

        // ---------- Вкладка Hunter ----------
        private void OnFoundSeed(string mnemonic, string address, string privateKey)
        {
            Dispatcher.Invoke(() =>
            {
                FoundSeedsListBox.Items.Add($"Mnemonic: {mnemonic}\nAddress: {address}\nPrivate Key: {privateKey}\n");
            });
        }

        private void UpdateHunterStats(object sender, EventArgs e)
        {
            ulong count = GetHunterCheckedCount();
            HunterStatsText.Text = $"Checked: {count} seeds";
        }

        private void StartHunter_Click(object sender, RoutedEventArgs e)
        {
            if (!OpenDatabase(HunterDbPathTextBox.Text))
            {
                MessageBox.Show("Failed to open database.");
                return;
            }

            if (!int.TryParse(ThreadsTextBox.Text, out int threads) || threads < 1)
                threads = 4;

            int mask = 0;
            if (BtcP2pkhCheck.IsChecked == true) mask |= 1;
            if (BtcP2shCheck.IsChecked == true) mask |= 2;
            if (BtcBech32Check.IsChecked == true) mask |= 4;
            if (EthCheck.IsChecked == true) mask |= 8;

            if (StartHunter(HunterDbPathTextBox.Text, threads, mask))
            {
                hunterTimer.Start();
                MessageBox.Show("Hunter started.");
            }
            else
            {
                MessageBox.Show("Failed to start hunter.");
            }
        }

        private void StopHunter_Click(object sender, RoutedEventArgs e)
        {
            StopHunter();
            hunterTimer.Stop();
            UpdateHunterStats(null, null);
        }
    }

    // ---------- Класс сканера блокчейна с проверкой неактивности > 365 дней ----------
    public class BlockchainScanner
    {
        private readonly HttpClient http = new HttpClient();
        public event Action<string> LogMessage;
        public event Action<string, double> AddressFound;

        public BlockchainScanner()
        {
            http.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
        }

        public async Task ScanFromAddress(string startAddress, int maxDepth)
        {
            var visited = new HashSet<string>();
            await ScanRecursive(startAddress, maxDepth, visited);
        }

        private async Task ScanRecursive(string address, int depth, HashSet<string> visited)
        {
            if (depth < 0 || visited.Contains(address)) return;
            visited.Add(address);
            LogMessage?.Invoke($"Сканирую {address} (осталось глубин: {depth})");

            (long balanceSat, List<string> relatedAddresses) = await TryGetAddressData(address);

            double btcBalance = balanceSat / 1e8;
            if (btcBalance > 0)
            {
                // Проверяем, неактивен ли адрес более 365 дней
                bool isInactive = await IsInactiveFor365Days(address);
                if (isInactive)
                {
                    LogMessage?.Invoke($"  -> баланс: {btcBalance} BTC (неактивен > 365 дней)");
                    AddressFound?.Invoke(address, btcBalance);
                }
                else
                {
                    LogMessage?.Invoke($"  -> баланс: {btcBalance} BTC (активен, пропускаем)");
                }
            }

            if (depth > 0)
            {
                foreach (string addr in relatedAddresses)
                {
                    await ScanRecursive(addr, depth - 1, visited);
                }
            }
        }

        // Проверка, что адрес не имел транзакций более 365 дней
        private async Task<bool> IsInactiveFor365Days(string address)
        {
            // Попытка через Blockstream.info
            try
            {
                string txsUrl = $"https://blockstream.info/api/address/{address}/txs";
                string txsJson = await http.GetStringAsync(txsUrl);
                var txs = JArray.Parse(txsJson);
                if (txs.Count > 0)
                {
                    var latestTx = txs[0];
                    long? timestamp = latestTx["status"]?["block_time"]?.Value<long>();
                    if (timestamp.HasValue)
                    {
                        DateTime txTime = DateTimeOffset.FromUnixTimeSeconds(timestamp.Value).UtcDateTime;
                        return (DateTime.UtcNow - txTime).TotalDays > 365;
                    }
                }
                else
                {
                    // Нет транзакций → неактивен
                    return true;
                }
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"  -> Blockstream tx history error: {ex.Message}. Trying Blockchain.info...");
            }

            // Запасной вариант: Blockchain.info
            try
            {
                string url = $"https://blockchain.info/rawaddr/{address}";
                string json = await http.GetStringAsync(url);
                var data = JObject.Parse(json);
                var txs = data["txs"] as JArray;
                if (txs != null && txs.Count > 0)
                {
                    var latestTx = txs[0];
                    long timestamp = latestTx["time"]?.Value<long>() ?? 0;
                    if (timestamp > 0)
                    {
                        DateTime txTime = DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime;
                        return (DateTime.UtcNow - txTime).TotalDays > 365;
                    }
                }
                else
                {
                    return true;
                }
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"  -> Blockchain.info tx history error: {ex.Message}.");
            }

            // Если не удалось получить историю, пропускаем (возвращаем false)
            return false;
        }

        private async Task<(long balance, List<string> addresses)> TryGetAddressData(string address)
        {
            // Попытка 1: Blockstream.info
            try
            {
                string url = $"https://blockstream.info/api/address/{address}";
                string json = await http.GetStringAsync(url);
                var data = JObject.Parse(json);

                long funded = data["chain_stats"]?["funded_txo_sum"]?.Value<long>() ?? 0;
                long spent = data["chain_stats"]?["spent_txo_sum"]?.Value<long>() ?? 0;
                long balance = funded - spent;

                var addresses = new List<string>();
                string txsUrl = $"https://blockstream.info/api/address/{address}/txs";
                string txsJson = await http.GetStringAsync(txsUrl);
                var txs = JArray.Parse(txsJson);
                foreach (var tx in txs.Take(25))
                {
                    foreach (var input in tx["vin"] ?? Enumerable.Empty<JToken>())
                    {
                        string addr = input["prevout"]?["scriptpubkey_address"]?.ToString();
                        if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                    }
                    foreach (var output in tx["vout"] ?? Enumerable.Empty<JToken>())
                    {
                        string addr = output["scriptpubkey_address"]?.ToString();
                        if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                    }
                }
                return (balance, addresses.Distinct().ToList());
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"  -> Blockstream API ошибка: {ex.Message}. Пробуем Blockchain.info...");
            }

            // Попытка 2: Blockchain.info
            try
            {
                string url = $"https://blockchain.info/rawaddr/{address}";
                string json = await http.GetStringAsync(url);
                var data = JObject.Parse(json);

                long balance = data["final_balance"]?.Value<long>() ?? 0;

                var addresses = new HashSet<string>();
                var txs = data["txs"] as JArray;
                if (txs != null)
                {
                    foreach (var tx in txs.Take(25))
                    {
                        foreach (var input in tx["inputs"] ?? Enumerable.Empty<JToken>())
                        {
                            string addr = input["prev_out"]?["addr"]?.ToString();
                            if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                        }
                        foreach (var output in tx["out"] ?? Enumerable.Empty<JToken>())
                        {
                            string addr = output["addr"]?.ToString();
                            if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                        }
                    }
                }
                return (balance, addresses.ToList());
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"  -> Blockchain.info API ошибка: {ex.Message}. Пробуем SoChain...");
            }

            // Попытка 3: SoChain
            try
            {
                string url = $"https://chain.so/api/v2/get_address_balance/BTC/{address}";
                string json = await http.GetStringAsync(url);
                var data = JObject.Parse(json);

                string balanceStr = data["data"]?["confirmed_balance"]?.ToString();
                long balance = string.IsNullOrEmpty(balanceStr) ? 0 : long.Parse(balanceStr);

                return (balance, new List<string>());
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"  -> SoChain API ошибка: {ex.Message}. Больше API нет.");
            }

            return (0, new List<string>());
        }
    }
}