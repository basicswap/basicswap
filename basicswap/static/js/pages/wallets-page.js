(function() {
  'use strict';

  const WalletsPage = {
    
    init: function() {
      this.setupWebSocketUpdates();
    },

    setupWebSocketUpdates: function() {
      if (window.WebSocketManager && typeof window.WebSocketManager.initialize === 'function') {
        window.WebSocketManager.initialize();
      }

      if (window.BalanceUpdatesManager) {
        window.BalanceUpdatesManager.setup({
          contextKey: 'wallets',
          balanceUpdateCallback: this.updateWalletBalances.bind(this),
          swapEventCallback: this.updateWalletBalances.bind(this),
          errorContext: 'Wallets',
          enablePeriodicRefresh: true,
          periodicInterval: 60000
        });

        if (window.WebSocketManager && typeof window.WebSocketManager.addMessageHandler === 'function') {
          const priceHandlerId = window.WebSocketManager.addMessageHandler('message', (data) => {
            if (data && data.event) {
              if (data.event === 'price_updated' || data.event === 'prices_updated') {
                clearTimeout(window.walletsPriceUpdateTimeout);
                window.walletsPriceUpdateTimeout = CleanupManager.setTimeout(() => {
                  if (window.WalletManager && typeof window.WalletManager.updatePrices === 'function') {
                    window.WalletManager.updatePrices(true);
                  }
                }, 500);
              }
            }
          });
          window.walletsPriceHandlerId = priceHandlerId;
        }
      }
    },

    updateWalletBalances: function(balanceData) {
      if (balanceData) {
        balanceData.forEach(coin => {
          this.updateWalletDisplay(coin);
        });

        CleanupManager.setTimeout(() => {
          if (window.WalletManager && typeof window.WalletManager.updatePrices === 'function') {
            window.WalletManager.updatePrices(true);
          }
        }, 250);
      } else {
        window.BalanceUpdatesManager.fetchBalanceData()
          .then(data => this.updateWalletBalances(data))
          .catch(error => {
            console.error('Error updating wallet balances:', error);
          });
      }
    },

    updateWalletDisplay: function(coinData) {
      if (coinData.name === 'Particl Anon') {
        this.updateSpecificBalance('Particl', 'Anon Balance:', coinData.balance, coinData.ticker || 'PART');
        this.updatePendingBalance('Particl', 'Anon Balance:', coinData.pending, coinData.ticker || 'PART', 'Anon Pending:');
      } else if (coinData.name === 'Particl Blind') {
        this.updateSpecificBalance('Particl', 'Blind Balance:', coinData.balance, coinData.ticker || 'PART');
        this.updatePendingBalance('Particl', 'Blind Balance:', coinData.pending, coinData.ticker || 'PART', 'Blind Unconfirmed:');
      } else if (coinData.name === 'Litecoin MWEB') {
        this.updateSpecificBalance('Litecoin', 'MWEB Balance:', coinData.balance, coinData.ticker || 'LTC');
        this.updatePendingBalance('Litecoin', 'MWEB Balance:', coinData.pending, coinData.ticker || 'LTC', 'MWEB Pending:');
      } else {
        this.updateSpecificBalance(coinData.name, 'Balance:', coinData.balance, coinData.symbol || coinData.ticker || coinData.name);

        if (coinData.mweb_balance !== undefined) {
          this.updateSpecificBalance(coinData.name, 'MWEB Balance:', coinData.mweb_balance, coinData.symbol || coinData.ticker || coinData.name);
        }
        if (coinData.spark_balance !== undefined) {
          this.updateSpecificBalance(coinData.name, 'Spark Balance:', coinData.spark_balance, coinData.symbol || coinData.ticker || coinData.name);
        }
        if (coinData.blind_balance !== undefined) {
          this.updateSpecificBalance(coinData.name, 'Blind Balance:', coinData.blind_balance, coinData.symbol || coinData.ticker || coinData.name);
        }
        if (coinData.anon_balance !== undefined) {
          this.updateSpecificBalance(coinData.name, 'Anon Balance:', coinData.anon_balance, coinData.symbol || coinData.ticker || coinData.name);
        }

        this.updatePendingBalance(coinData.name, 'Balance:', coinData.pending, coinData.symbol || coinData.ticker || coinData.name, 'Pending:');
      }

      if (coinData.scan_status || coinData.electrum_synced !== undefined) {
        this.updateScanStatus(coinData);
      }

      if (coinData.version) {
        const versionEl = document.querySelector(`.electrum-version[data-coin="${coinData.name}"]`);
        if (versionEl && versionEl.textContent !== coinData.version) {
          versionEl.textContent = coinData.version;
        }
      }
      if (coinData.electrum_server) {
        const serverEl = document.querySelector(`.electrum-server[data-coin="${coinData.name}"]`);
        if (serverEl && serverEl.textContent !== coinData.electrum_server) {
          serverEl.textContent = coinData.electrum_server;
        }
      }
    },

    updateScanStatus: function(coinData) {
      const scanStatusEl = document.querySelector(`.scan-status[data-coin="${coinData.name}"]`);
      if (!scanStatusEl) return;

      const status = coinData.scan_status;
      if (status && status.in_progress) {
        scanStatusEl.innerHTML = `
          <div class="flex items-center justify-between text-xs">
            <span class="text-blue-600 dark:text-blue-300">
              <svg class="inline-block w-3 h-3 mr-1 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Scanning ${status.status}
            </span>
            <span class="text-blue-500 dark:text-blue-200 font-medium">${status.progress}%</span>
          </div>
          <div class="w-full bg-blue-200 dark:bg-gray-700 rounded-full h-1 mt-1">
            <div class="bg-blue-600 dark:bg-blue-400 h-1 rounded-full transition-all" style="width: ${status.progress}%"></div>
          </div>
        `;
      } else if (coinData.electrum_synced) {
        const height = coinData.electrum_height || '';
        scanStatusEl.innerHTML = `
          <div class="bg-green-50 dark:bg-gray-500 p-2 rounded">
            <div class="flex items-center text-xs text-green-600 dark:text-green-400">
              Electrum Wallet Synced (${height})
            </div>
          </div>
        `;
      } else if (coinData.electrum_synced === false) {
        scanStatusEl.innerHTML = `
          <div class="bg-yellow-50 dark:bg-gray-500 p-2 rounded">
            <div class="flex items-center text-xs text-yellow-600 dark:text-yellow-400">
              Waiting for Electrum Server...
            </div>
          </div>
        `;
      } else {
        scanStatusEl.innerHTML = `
          <div class="bg-green-50 dark:bg-gray-500 p-2 rounded">
            <div class="flex items-center text-xs text-green-600 dark:text-green-400">
              Electrum Wallet Synced
            </div>
          </div>
        `;
      }
    },

    updateSpecificBalance: function(coinName, labelText, balance, ticker, isPending = false) {
      const balanceElements = document.querySelectorAll('.coinname-value[data-coinname]');

      balanceElements.forEach(element => {
        const elementCoinName = element.getAttribute('data-coinname');

        if (elementCoinName === coinName) {
          const parentDiv = element.closest('.flex.mb-2.justify-between.items-center');
          const labelElement = parentDiv ? parentDiv.querySelector('h4') : null;

          if (labelElement) {
            const currentLabel = labelElement.textContent.trim();

            if (currentLabel === labelText) {
              const cleanBalance = balance.toString().replace(/^\+/, '');
              if (isPending) {
                element.textContent = `+${cleanBalance} ${ticker}`;
              } else {
                element.textContent = `${balance} ${ticker}`;
              }
              element.setAttribute('data-original-value', `${cleanBalance} ${ticker}`);
            }
          }
        }
      });
    },

    removePendingBalance: function(coinName, pendingLabel) {
      const balanceElements = document.querySelectorAll('.coinname-value[data-coinname]');

      balanceElements.forEach(element => {
        const elementCoinName = element.getAttribute('data-coinname');

        if (elementCoinName === coinName) {
          const parentDiv = element.closest('.flex.mb-2.justify-between.items-center');
          const labelElement = parentDiv ? parentDiv.querySelector('h4') : null;

          if (labelElement) {
            if (labelElement.textContent.trim() === pendingLabel) {
              const nextElement = parentDiv.nextElementSibling;
              if (nextElement && nextElement.querySelector('h4')?.textContent.includes('USD value:')) {
                nextElement.remove();
              }
              parentDiv.remove();
            }
          }
        }
      });
    },

    updatePendingBalance: function(coinName, balanceType, pendingAmount, ticker, pendingLabel) {
      if (!(parseFloat(pendingAmount) > 0)) {
        this.removePendingBalance(coinName, pendingLabel);
        return;
      }

      const balanceElements = document.querySelectorAll('.coinname-value[data-coinname]');
      let targetElement = null;

      balanceElements.forEach(element => {
        const elementCoinName = element.getAttribute('data-coinname');
        if (elementCoinName === coinName) {
          const parentElement = element.closest('.flex.mb-2.justify-between.items-center');
          if (parentElement) {
            const labelElement = parentElement.querySelector('h4');
            if (labelElement && labelElement.textContent.trim() === balanceType) {
              targetElement = parentElement;
            }
          }
        }
      });

      if (!targetElement) return;

      let insertAfterElement = targetElement;
      let nextElement = targetElement.nextElementSibling;
      while (nextElement) {
        const labelElement = nextElement.querySelector('h4');
        if (labelElement) {
          const labelText = labelElement.textContent;
          if (labelText.includes('USD value:') && !labelText.includes('Pending') && !labelText.includes('Unconfirmed')) {
            insertAfterElement = nextElement;
            break;
          }
          if (labelText.includes('Balance:') || labelText.includes('Pending:') || labelText.includes('Unconfirmed:')) {
            break;
          }
        }
        nextElement = nextElement.nextElementSibling;
      }

      let pendingElement = insertAfterElement.nextElementSibling;
      while (pendingElement && pendingElement.querySelector('h4')?.textContent.trim() !== pendingLabel) {
        pendingElement = pendingElement.nextElementSibling;
        if (pendingElement && pendingElement.querySelector('h4')?.textContent.includes('Balance:')) {
          pendingElement = null;
          break;
        }
      }

      if (!pendingElement) {
        const pillClass = 'bold inline-block py-1 px-2 rounded-full bg-green-100 text-xs text-green-500 dark:bg-gray-500 dark:text-green-500';
        const labelClass = 'text-xs font-bold text-green-500 dark:text-green-500';

        pendingElement = document.createElement('div');
        pendingElement.className = 'flex mb-2 justify-between items-center';
        pendingElement.innerHTML = `
          <h4 class="${labelClass}">${pendingLabel}</h4>
          <span class="${pillClass} coinname-value" data-coinname="${coinName}"></span>
        `;

        const usdDiv = document.createElement('div');
        usdDiv.className = 'flex mb-2 justify-between items-center';
        usdDiv.innerHTML = `
          <h4 class="${labelClass}">${pendingLabel.replace(':', '')} USD value:</h4>
          <div class="${pillClass} usd-value"></div>
        `;

        insertAfterElement.after(pendingElement, usdDiv);
      }

      const pendingSpan = pendingElement.querySelector('.coinname-value');
      const pendingText = `+${pendingAmount} ${ticker}`;
      pendingSpan.textContent = pendingText;
      pendingSpan.setAttribute('data-original-value', pendingText);
    }
  };

  document.addEventListener('DOMContentLoaded', function() {
    WalletsPage.init();
  });

  window.WalletsPage = WalletsPage;

})();
