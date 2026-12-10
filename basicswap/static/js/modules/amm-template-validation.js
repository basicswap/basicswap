(function() {
    const VALID_OFFER_MODES = ['legacy', 'one_time', 'fixed_total', 'standing'];
    const MIN_OFFER_VALID_SECONDS = 600;
    const MIN_REVOKE_DRIFT_PERCENT = 0.5;

    function isPositiveNumber(value) {
        const n = parseFloat(value);
        return !isNaN(n) && n > 0;
    }

    function isSet(value) {
        return value !== undefined && value !== null && value !== '';
    }

    function coinMinAmount(coin) {
        const minAmounts = window.ammTablesConfig && window.ammTablesConfig.coinMinAmounts;
        return minAmounts && minAmounts[coin] !== undefined ? minAmounts[coin] : null;
    }

    function createResult() {
        const issues = [];
        return {
            fail: (field, message) => issues.push({ field: field, message: message }),
            done: () => ({
                valid: issues.length === 0,
                issues: issues,
                errors: issues.map(issue => issue.message)
            })
        };
    }

    function checkCommon(template, result) {
        if (!template.name || !String(template.name).trim()) {
            result.fail('name', 'Name is required and cannot be empty.');
        }

        if (!template.coin_from || !template.coin_to) {
            result.fail('coin_from', 'Please select both Coin From and Coin To.');
        } else if (template.coin_from === template.coin_to) {
            result.fail('coin_to', 'Coin From and Coin To must be different.');
        }

        if (!isPositiveNumber(template.amount)) {
            result.fail('amount', 'Amount must be greater than zero.');
        }
    }

    function checkAtLeastCoinMin(template, field, label, value, result) {
        const minAmount = coinMinAmount(template.coin_from);
        if (minAmount !== null && value < parseFloat(minAmount)) {
            result.fail(field, `${label} must be at least the ${template.coin_from} minimum of ${minAmount}.`);
        }
    }

    function validateOffer(offer) {
        const result = createResult();
        checkCommon(offer, result);

        const amount = parseFloat(offer.amount);
        if (!isNaN(amount)) {
            checkAtLeastCoinMin(offer, 'amount', 'Amount', amount, result);
        }

        const step = parseFloat(offer.amount_step);
        if (isNaN(step)) {
            result.fail('amount_step', 'Offer Size Increment is required. This privacy feature prevents revealing your exact wallet balance.');
        } else if (step <= 0) {
            result.fail('amount_step', 'Offer Size Increment must be greater than zero.');
        } else if (!isNaN(amount) && step > amount) {
            result.fail('amount_step', `Offer Size Increment (${step}) cannot be greater than the offer amount (${amount}).`);
        } else {
            checkAtLeastCoinMin(offer, 'amount_step', 'Offer Size Increment', step, result);
        }

        if (isSet(offer.min_swap_amount)) {
            const minSwap = parseFloat(offer.min_swap_amount);
            if (isNaN(minSwap)) {
                result.fail('min_swap_amount', 'Min Swap Amount must be a valid number.');
            } else if (!isNaN(amount) && minSwap > amount) {
                result.fail('min_swap_amount', `Min Swap Amount (${minSwap}) cannot be greater than the offer amount (${amount}).`);
            } else {
                checkAtLeastCoinMin(offer, 'min_swap_amount', 'Min Swap Amount', minSwap, result);
            }
        }

        if (isSet(offer.offer_valid_seconds)) {
            const seconds = parseInt(offer.offer_valid_seconds);
            if (isNaN(seconds) || seconds < MIN_OFFER_VALID_SECONDS) {
                result.fail('offer_valid_seconds', 'Offer valid seconds must be at least ' + MIN_OFFER_VALID_SECONDS + ' (10 minutes).');
            }
        }

        if (isSet(offer.revoke_drift_percent)) {
            const drift = parseFloat(offer.revoke_drift_percent);
            if (isNaN(drift) || (drift !== 0 && drift < MIN_REVOKE_DRIFT_PERCENT)) {
                result.fail('revoke_drift_percent', `Revoke on Rate Drift must be 0 (off) or at least ${MIN_REVOKE_DRIFT_PERCENT}%.`);
            }
        }

        const mode = offer.offer_mode || 'standing';
        if (VALID_OFFER_MODES.indexOf(mode) === -1) {
            result.fail('offer_mode', 'Invalid offer mode.');
        }

        if (isSet(offer.min_coin_from_amt)) {
            const floor = parseFloat(offer.min_coin_from_amt);
            if (isNaN(floor) || floor < 0) {
                result.fail('min_coin_from_amt', 'Minimum Balance must be zero or greater.');
            }
        }

        if (mode === 'fixed_total') {
            const total = parseFloat(offer.total_to_sell);
            if (isNaN(total) || (!isNaN(amount) && total < amount)) {
                result.fail('total_to_sell', 'Total to Sell must be at least the offer amount.');
            }
        }

        return result.done();
    }

    function validateBid(bid) {
        const result = createResult();
        checkCommon(bid, result);

        if (isSet(bid.min_swap_amount)) {
            const minSwap = parseFloat(bid.min_swap_amount);
            if (isNaN(minSwap)) {
                result.fail('min_swap_amount', 'Min Swap Amount must be a valid number.');
            } else {
                checkAtLeastCoinMin(bid, 'min_swap_amount', 'Min Swap Amount', minSwap, result);
            }
        }

        return result.done();
    }

    window.AmmTemplateValidation = {
        VALID_OFFER_MODES: VALID_OFFER_MODES,
        MIN_OFFER_VALID_SECONDS: MIN_OFFER_VALID_SECONDS,
        coinMinAmount: coinMinAmount,
        validateOffer: validateOffer,
        validateBid: validateBid
    };
})();
