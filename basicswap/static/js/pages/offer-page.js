(function() {
  'use strict';

  const OfferPage = {
    xhr_rates: null,
    xhr_bid_params: null,
    xhr_bid_prefund: null,

    init: function() {
      this.xhr_rates = new XMLHttpRequest();
      this.xhr_bid_params = new XMLHttpRequest();
      this.xhr_bid_prefund = new XMLHttpRequest();

      this.setupXHRHandlers();
      this.setupEventListeners();
      this.handleBidsPageAddress();
    },

    setupXHRHandlers: function() {
      this.xhr_rates.onload = () => {
        if (this.xhr_rates.status == 200) {
          const obj = JSON.parse(this.xhr_rates.response);
          const inner_html = '<h4 class="bold">Rates</h4><pre><code>' + window.config.utils.escapeHtml(JSON.stringify(obj, null, '  ')) + '</code></pre>';
          const ratesDisplay = document.getElementById('rates_display');
          if (ratesDisplay) {
            ratesDisplay.innerHTML = inner_html;
          }
        }
      };

      this.xhr_bid_params.onload = () => {
        // Reenable "Send Bid" once the amounts are updated after deselecting subfee.
        this.setSendBidWaiting(false);
        if (this.xhr_bid_params.status == 200) {
          const obj = JSON.parse(this.xhr_bid_params.response);
          const bidAmountSendInput = document.getElementById('bid_amount_send');
          if (bidAmountSendInput) {
            bidAmountSendInput.value = obj['amount_to'];
          }
        }
      };
      this.xhr_bid_params.onerror = () => {
        this.setSendBidWaiting(false);
      };

      this.xhr_bid_prefund.onload = () => {
        const bidSubfee = document.getElementById('subfee_bid');
        if (!bidSubfee || !bidSubfee.checked) {
          // Subfee was deselected while waiting, discard the stale response.
          return;
        }
        let obj = null;
        if (this.xhr_bid_prefund.status == 200) {
          try {
            obj = JSON.parse(this.xhr_bid_prefund.response);
          } catch (e) {
            obj = null;
          }
        }
        if (!obj || obj['error']) {
          let message = 'Failed to create the prefunded bid transaction';
          if (obj && obj['error']) {
            message += ': ' + obj['error'];
          }
          message += '. Deselect subfee to continue.';
          this.setSendBidWaiting(true, message);
          return;
        }
        const bidAmountInput = document.getElementById('bid_amount');
        if (bidAmountInput) {
          bidAmountInput.value = obj['amount_from'];
        }
        const prefundedBidInput = document.getElementById('prefunded_bid_tx');
        if (prefundedBidInput) {
          prefundedBidInput.value = obj['bid_tx'];
        }
        this.setSendBidWaiting(false);
      };
      this.xhr_bid_prefund.onerror = () => {
        this.setSendBidWaiting(true, 'Failed to create the prefunded bid transaction. Deselect subfee to continue.');
      };
    },

    setSendBidWaiting: function(waiting, message) {
      const sendBidBtn = document.querySelector('button[name="sendbid"][value="Send Bid"]');
      if (sendBidBtn) {
        sendBidBtn.disabled = waiting;
        sendBidBtn.classList.toggle('opacity-50', waiting);
        sendBidBtn.classList.toggle('cursor-not-allowed', waiting);
      }
      const waitMsg = document.getElementById('sendbid_wait_msg');
      if (waitMsg) {
        waitMsg.textContent = message || 'Preparing the prefunded bid transaction, please wait...';
        waitMsg.classList.toggle('hidden', !waiting);
      }
    },

    setupEventListeners: function() {
      const sendBidBtn = document.querySelector('button[name="sendbid"][value="Send Bid"]');
      if (sendBidBtn) {
        sendBidBtn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          this.showConfirmModal();
        });
      }

      const modalCancelBtn = document.querySelector('#confirmModal [data-hide-modal]');
      if (modalCancelBtn) {
        modalCancelBtn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          this.hideConfirmModal();
        });
      }

      const confirmModal = document.getElementById('confirmModal');
      if (confirmModal) {
        confirmModal.addEventListener('click', (e) => {
          if (e.target === confirmModal || e.target.classList.contains('bg-opacity-50')) {
            this.hideConfirmModal();
          }
        });
      }

      const mainCancelBtn = document.querySelector('button[name="cancel"]');
      if (mainCancelBtn) {
        mainCancelBtn.onclick = this.handleCancelClick.bind(this);
      }

      const errorOkBtn = document.getElementById('errorOk');
      if (errorOkBtn) {
        errorOkBtn.addEventListener('click', this.hideErrorModal.bind(this));
      }
    },

    lookup_rates: function() {
      const coin_from = document.getElementById('coin_from')?.value;
      const coin_to = document.getElementById('coin_to')?.value;

      if (!coin_from || !coin_to || coin_from === '-1' || coin_to === '-1') {
        alert('Coins from and to must be set first.');
        return;
      }

      const ratesDisplay = document.getElementById('rates_display');
      if (ratesDisplay) {
        ratesDisplay.innerHTML = '<h4>Rates</h4><p>Updating...</p>';
      }

      this.xhr_rates.open('POST', '/json/rates');
      this.xhr_rates.setRequestHeader('Content-type', 'application/x-www-form-urlencoded');
      this.xhr_rates.send(`coin_from=${coin_from}&coin_to=${coin_to}&max_age=60`);
    },

    resetForm: function() {
      const bidAmountSendInput = document.getElementById('bid_amount_send');
      const bidAmountInput = document.getElementById('bid_amount');
      const bidRateInput = document.getElementById('bid_rate');
      const validMinsInput = document.querySelector('input[name="validmins"]');
      const amtVar = document.getElementById('amt_var')?.value === 'True';

      if (bidAmountSendInput) {
        bidAmountSendInput.value = amtVar ? '' : bidAmountSendInput.getAttribute('max');
      }
      if (bidAmountInput) {
        bidAmountInput.value = amtVar ? '' : bidAmountInput.getAttribute('max');
      }
      if (bidRateInput && !bidRateInput.disabled) {
        const defaultRate = document.getElementById('offer_rate')?.value || '';
        bidRateInput.value = defaultRate;
      }
      if (validMinsInput) {
        validMinsInput.value = "60";
      }
      if (!amtVar) {
        this.updateBidParams('rate');
      }

      const errorMessages = document.querySelectorAll('.error-message');
      errorMessages.forEach(msg => msg.remove());

      const inputs = document.querySelectorAll('input');
      inputs.forEach(input => {
        input.classList.remove('border-red-500', 'focus:border-red-500');
      });
    },

    roundUpToDecimals: function(value, decimals) {
      const factor = Math.pow(10, decimals);
      return Math.ceil(value * factor) / factor;
    },

    updateBidParams: function(value_changed) {
      const coin_from = document.getElementById('coin_from')?.value;
      const coin_to = document.getElementById('coin_to')?.value;
      const coin_from_exp = parseInt(document.getElementById('coin_from_exp')?.value || '8');
      const coin_to_exp = parseInt(document.getElementById('coin_to_exp')?.value || '8');
      const amt_var = document.getElementById('amt_var')?.value;
      const rate_var = document.getElementById('rate_var')?.value;
      const bidAmountInput = document.getElementById('bid_amount');
      const bidAmountSendInput = document.getElementById('bid_amount_send');
      const bidRateInput = document.getElementById('bid_rate');
      const offerRateInput = document.getElementById('offer_rate');
      const bidSubfee = document.getElementById('subfee_bid');

      if (!coin_from || !coin_to || !amt_var || !rate_var) return;

      const rate = rate_var === 'True' && bidRateInput ?
        parseFloat(bidRateInput.value) || 0 :
        parseFloat(offerRateInput?.value || '0');

      if (!rate) return;

      if (value_changed === 'rate') {
        if (bidAmountSendInput && bidAmountInput) {
          const sendAmount = parseFloat(bidAmountSendInput.value) || 0;
          const receiveAmount = (sendAmount / rate).toFixed(coin_from_exp);
          bidAmountInput.value = receiveAmount;
        }
      } else if (value_changed === 'sending' || value_changed === 'subfee') {
        if (bidAmountSendInput && bidAmountInput) {
          const sendAmount = parseFloat(bidAmountSendInput.value) || 0;
          const receiveAmount = (sendAmount / rate).toFixed(coin_from_exp);
          bidAmountInput.value = receiveAmount;
        }
      } else if (value_changed === 'receiving') {
        if (bidAmountInput && bidAmountSendInput) {
          const receiveAmount = parseFloat(bidAmountInput.value) || 0;
          const sendAmount = this.roundUpToDecimals(receiveAmount * rate, coin_to_exp).toFixed(coin_to_exp);
          bidAmountSendInput.value = sendAmount;
        }
      }

      this.validateAmountsAfterChange();

      if (bidSubfee && bidSubfee.checked) {
        bidAmountInput.readOnly = true;

        const prefundedBidInput = document.getElementById('prefunded_bid_tx');
        if (prefundedBidInput) {
          prefundedBidInput.value = "";
        }

        const offer_id = document.getElementById('offer_id')?.value || '';
        if (!offer_id) {
          console.log("offer_id not found!");
          return;
        }
        this.setSendBidWaiting(true);
        this.xhr_bid_prefund.open('POST', '/json/getsubfeebidtx');
        this.xhr_bid_prefund.setRequestHeader('Content-type', 'application/json;charset=UTF-8');
        const data = { offer_id: offer_id, amount_to: bidAmountSendInput.value , bid_rate: rate};
        this.xhr_bid_prefund.overrideMimeType("application/json");
        this.xhr_bid_prefund.send(JSON.stringify(data));
        return;
      }
      bidAmountInput.readOnly = false;
      const prefundedBidInput = document.getElementById('prefunded_bid_tx');
      if (prefundedBidInput) {
        prefundedBidInput.value = "";
      }

      this.xhr_bid_params.open('POST', '/json/rate');
      this.xhr_bid_params.setRequestHeader('Content-type', 'application/x-www-form-urlencoded');
      this.xhr_bid_params.overrideMimeType("application/json");
      this.xhr_bid_params.send(`coin_from=${coin_from}&coin_to=${coin_to}&rate=${rate}&amt_from=${bidAmountInput?.value || '0'}`);
    },

    validateAmountsAfterChange: function() {
      const bidAmountSendInput = document.getElementById('bid_amount_send');
      const bidAmountInput = document.getElementById('bid_amount');

      if (bidAmountSendInput) {
        const maxSend = parseFloat(bidAmountSendInput.getAttribute('max'));
        this.validateMaxAmount(bidAmountSendInput, maxSend);
      }
      if (bidAmountInput) {
        const maxReceive = parseFloat(bidAmountInput.getAttribute('max'));
        this.validateMaxAmount(bidAmountInput, maxReceive);
      }
    },

    validateMaxAmount: function(input, maxAmount) {
      if (!input) return;
      const value = parseFloat(input.value) || 0;
      if (value > maxAmount) {
        input.value = maxAmount;
      }
    },

    showErrorModal: function(title, message) {
      document.getElementById('errorTitle').textContent = title || 'Error';
      document.getElementById('errorMessage').textContent = message || 'An error occurred';
      const modal = document.getElementById('errorModal');
      if (modal) {
        modal.classList.remove('hidden');
      }
    },

    hideErrorModal: function() {
      const modal = document.getElementById('errorModal');
      if (modal) {
        modal.classList.add('hidden');
      }
    },

    showConfirmModal: function() {
      const bidAmountSendInput = document.getElementById('bid_amount_send');
      const bidAmountInput = document.getElementById('bid_amount');
      const validMinsInput = document.querySelector('input[name="validmins"]');
      const addrFromSelect = document.querySelector('select[name="addr_from"]');

      let sendAmount = 0;
      let receiveAmount = 0;

      if (bidAmountSendInput && bidAmountSendInput.value) {
        sendAmount = parseFloat(bidAmountSendInput.value) || 0;
      }

      if (bidAmountInput && bidAmountInput.value) {
        receiveAmount = parseFloat(bidAmountInput.value) || 0;
      }

      if (sendAmount <= 0 || receiveAmount <= 0) {
        this.showErrorModal('Validation Error', 'Please enter valid amounts for both sending and receiving.');
        return false;
      }
      let subfee = false;
      const checkbox = document.getElementById('subfee_bid');
      if (checkbox) {
        subfee = checkbox.checked;
      }

      const coinFrom = document.getElementById('coin_from_name')?.value || '';
      const coinTo = document.getElementById('coin_to_name')?.value || '';
      const tlaFrom = document.getElementById('tla_from')?.value || '';
      const tlaTo = document.getElementById('tla_to')?.value || '';

      const validMins = validMinsInput ? validMinsInput.value : '60';

      const addrFrom = addrFromSelect ? addrFromSelect.value : '';

      const modalAmtReceive = document.getElementById('modal-amt-receive');
      const modalReceiveCurrency = document.getElementById('modal-receive-currency');
      const modalAmtSend = document.getElementById('modal-amt-send');
      const modalSendCurrency = document.getElementById('modal-send-currency');
      const modalAddrFrom = document.getElementById('modal-addr-from');
      const modalValidMins = document.getElementById('modal-valid-mins');

      if (modalAmtReceive) modalAmtReceive.textContent = receiveAmount.toFixed(8);
      if (modalReceiveCurrency) modalReceiveCurrency.textContent = ` ${tlaFrom}`;
      if (modalAmtSend) modalAmtSend.textContent = sendAmount.toFixed(8);
      if (modalSendCurrency) {
        modalSendCurrency.textContent = ` ${tlaTo}`;
        if (subfee) {
          modalSendCurrency.textContent += ` (incl fee)`;
        }
      }
      if (modalAddrFrom) modalAddrFrom.textContent = addrFrom || 'Default';
      if (modalValidMins) modalValidMins.textContent = validMins;

      const modalBurnHistory = document.getElementById('modal-earnest-burn-history');
      if (modalBurnHistory && addrFromSelect) {
        modalBurnHistory.textContent = this.earnestBurnHistoryText(addrFromSelect.selectedOptions[0], receiveAmount);
      }

      const modal = document.getElementById('confirmModal');
      if (modal) {
        modal.classList.remove('hidden');
      }
      return false;
    },

    hideConfirmModal: function() {
      const modal = document.getElementById('confirmModal');
      if (modal) {
        modal.classList.add('hidden');
      }
      return false;
    },

    handleBidsPageAddress: function() {
      const selectElement = document.querySelector('select[name="addr_from"]');
      const STORAGE_KEY = 'lastUsedAddressBids';

      if (!selectElement) return;

      const loadInitialAddress = () => {
        if (selectElement.querySelector('option[selected]')) return;
        const savedAddressJSON = localStorage.getItem(STORAGE_KEY);
        if (savedAddressJSON) {
          try {
            const savedAddress = JSON.parse(savedAddressJSON);
            selectElement.value = savedAddress.value;
          } catch (e) {
            selectFirstAddress();
          }
        } else {
          selectFirstAddress();
        }
      };

      const selectFirstAddress = () => {
        if (selectElement.options.length > 1) {
          const firstOption = selectElement.options[1];
          if (firstOption) {
            selectElement.value = firstOption.value;
            this.saveAddress(firstOption.value, firstOption.text);
          }
        }
      };

      selectElement.addEventListener('change', (event) => {
        this.saveAddress(event.target.value, event.target.selectedOptions[0].text);
        this.showEarnestBurnHistory(selectElement);
      });

      loadInitialAddress();
      this.showEarnestBurnHistory(selectElement);
      for (const id of ['bid_amount', 'bid_amount_send']) {
        document.getElementById(id)?.addEventListener('input', () => {
          setTimeout(() => this.showEarnestBurnHistory(selectElement), 0);
        });
      }
    },

    earnestBurnHistoryText: function(option, amount) {
      const info = document.getElementById('earnest_burn_history');
      const price = parseFloat(info?.dataset.burnPrice || '');
      const bidUsd = amount * price;
      if (!(bidUsd > 0)) {
        const ticker = document.getElementById('tla_from')?.value || '';
        return `No recent ${ticker} price to value this bid, so the burn is likely required.`;
      }
      const values = (option?.dataset.burnValues || '').split(',').filter(v => v !== '').map(Number);
      const failed = parseInt(option?.dataset.burnFailed || '0', 10);
      const failedWeight = parseInt(option?.dataset.burnFailedWeight || '0', 10);
      const window_ = parseInt(info?.dataset.burnWindow || '10', 10);
      const counted = values.filter(v => v * window_ >= bidUsd);
      const total = counted.reduce((sum, v) => sum + v, 0);
      const needed = bidUsd * (1 + failedWeight);
      const usd = (v) => `$${Math.round(v).toLocaleString('en-US')}`;
      const likely = total >= needed ? 'waived' : 'required';
      return `Swaps from this address with this offerer's address: ${counted.length} completed counting toward this bid, worth ${usd(total)} against ${usd(needed)} needed; ${failed} failed. Burn likely ${likely}.`;
    },

    showEarnestBurnHistory: function(selectElement) {
      const historyElement = document.getElementById('earnest_burn_history');
      if (historyElement) {
        const amount = parseFloat(document.getElementById('bid_amount')?.value) || 0;
        historyElement.textContent = this.earnestBurnHistoryText(selectElement.selectedOptions[0], amount);
      }
    },

    saveAddress: function(value, text) {
      const addressData = {
        value: value,
        text: text
      };
      localStorage.setItem('lastUsedAddressBids', JSON.stringify(addressData));
    },

    confirmPopup: function() {
      return confirm("Are you sure?");
    },

    handleCancelClick: function(event) {
      if (event) event.preventDefault();
      const pathParts = window.location.pathname.split('/');
      const offerId = pathParts[pathParts.indexOf('offer') + 1];
      window.location.href = `/offer/${offerId}`;
    },

    cleanup: function() {
    }
  };

  document.addEventListener('DOMContentLoaded', function() {
    OfferPage.init();

    if (window.CleanupManager) {
      CleanupManager.registerResource('offerPage', OfferPage, (page) => {
        if (page.cleanup) page.cleanup();
      });
    }
  });

  window.OfferPage = OfferPage;
  window.lookup_rates = OfferPage.lookup_rates.bind(OfferPage);
  window.resetForm = OfferPage.resetForm.bind(OfferPage);
  window.updateBidParams = OfferPage.updateBidParams.bind(OfferPage);
  window.validateMaxAmount = OfferPage.validateMaxAmount.bind(OfferPage);
  window.showConfirmModal = OfferPage.showConfirmModal.bind(OfferPage);
  window.hideConfirmModal = OfferPage.hideConfirmModal.bind(OfferPage);
  window.showErrorModal = OfferPage.showErrorModal.bind(OfferPage);
  window.hideErrorModal = OfferPage.hideErrorModal.bind(OfferPage);
  window.confirmPopup = OfferPage.confirmPopup.bind(OfferPage);
  window.handleBidsPageAddress = OfferPage.handleBidsPageAddress.bind(OfferPage);

})();
