(function(root, factory) {
    if (typeof define === 'function' && define.amd) {
        define([], factory);
    } else if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.CaptchaClient = factory();
    }
})(typeof self !== 'undefined' ? self : this, function() {
    'use strict';

    var DEFAULTS = {
        apiBase: '',
        maxMouse: 1000,
        maxKeys: 100,
        autoTelemetry: true,
        timeout: 15000,
        powTimeout: 60000
    };

    function sha256Hex(ascii) {
        function rightRotate(v, a) { return (v >>> a) | (v << (32 - a)); }
        var mathPow = Math.pow, maxWord = mathPow(2, 32);
        var result = "";
        var words = [], asciiBitLength = ascii.length * 8;
        var hash = sha256Hex.h = sha256Hex.h || [], k = sha256Hex.k = sha256Hex.k || [],
            primeCounter = k.length;
        var isComposite = {};
        for (var candidate = 2; primeCounter < 64; candidate++) {
            if (!isComposite[candidate]) {
                for (var i = 0; i < 313; i += candidate) isComposite[i] = candidate;
                hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
                k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
            }
        }
        ascii += "\x80";
        while (ascii.length % 64 - 56) ascii += "\x00";
        for (i = 0; i < ascii.length; i++) {
            var j = ascii.charCodeAt(i);
            if (j >> 8) return;
            words[i >> 2] |= j << ((3 - i) % 4) * 8;
        }
        words[words.length] = ((asciiBitLength / maxWord) | 0);
        words[words.length] = (asciiBitLength);
        for (j = 0; j < words.length;) {
            var w = words.slice(j, j += 16);
            var oldHash = hash;
            hash = hash.slice(0, 8);
            for (i = 0; i < 64; i++) {
                var w15 = w[i - 15], w2 = w[i - 2];
                var a = hash[0], e = hash[4];
                var temp1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
                    + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i]
                    + (w[i] = (i < 16) ? w[i] : (
                        w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
                        + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
                    ) | 0);
                var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
                    + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
                hash = [(temp1 + temp2) | 0].concat(hash);
                hash[4] = (hash[4] + temp1) | 0;
            }
            for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
        }
        for (i = 0; i < 8; i++) {
            for (j = 3; j + 1; j--) {
                var b = (hash[i] >> (j * 8)) & 255;
                result += ((b < 16) ? 0 : "") + b.toString(16);
            }
        }
        return result;
    }

    var WORKER_SRC = 'var sha256 = ' + sha256Hex.toString() + ';\n' + [
        'self.onmessage = function(e) {',
        '  var salt = e.data.salt, difficulty = e.data.difficulty;',
        '  var prefix = new Array(2 * Math.floor(difficulty / 8) + 1).join("0");',
        '  var rem = difficulty % 8;',
        '  var limit = rem > 0 ? Math.pow(2, 8 - rem) : 0;',
        '  var nonce = 0;',
        '  while (true) {',
        '    var h = sha256(salt + nonce);',
        '    var ok = h.lastIndexOf(prefix, 0) === 0;',
        '    if (ok && rem > 0) {',
        '      var byte = parseInt(h.substr(prefix.length, 2), 16);',
        '      ok = byte < limit;',
        '    }',
        '    if (ok) { self.postMessage({ nonce: nonce }); return; }',
        '    nonce++;',
        '  }',
        '};'
    ].join('\n');

    function CaptchaClient(options) {
        this.options = {};
        for (var k in DEFAULTS) {
            this.options[k] = DEFAULTS[k];
        }
        if (options) {
            for (var k2 in options) {
                this.options[k2] = options[k2];
            }
        }

        this.token = null;
        this.signature = null;
        this.image = null;
        this.imageType = null;
        this.expiresIn = 0;
        this.shownAt = 0;
        this.challengeExpiresAt = 0;
        this.active = false;
        this.pow = { salt: null, difficulty: 0, solution: null, token: null };

        this._powWorker = null;
        this._powTimer = null;
        this._powAbort = null;
        this._powPromise = null;
        this._lastKeyEvent = null;

        this.telemetry = {
            mouse: [],
            keys: [],
            meta: { solve_time: 0, screen: null }
        };

        this._listeners = {};
        this._boundHandlers = [];

        if (this.options.autoTelemetry) {
            this._installGlobalCollectors();
        }
    }

    CaptchaClient.prototype.on = function(event, handler) {
        if (!this._listeners[event]) {
            this._listeners[event] = [];
        }
        this._listeners[event].push(handler);
        return this;
    };

    CaptchaClient.prototype._emit = function(event, data) {
        var handlers = this._listeners[event];
        if (!handlers) return;
        for (var i = 0; i < handlers.length; i++) {
            try {
                handlers[i](data);
            } catch (e) {}
        }
    };

    CaptchaClient.prototype._installGlobalCollectors = function() {
        var self = this;

        var mouseHandler = function(e) {
            self._collectMouse(e.clientX, e.clientY);
        };
        var keyHandler = function(e) {
            self._collectKey(e);
        };

        document.addEventListener('mousemove', mouseHandler, { passive: true });
        document.addEventListener('keydown', keyHandler, true);

        this._boundHandlers.push(
            ['mousemove', document, mouseHandler],
            ['keydown', document, keyHandler]
        );
    };

    CaptchaClient.prototype._collectMouse = function(x, y) {
        if (this.telemetry.mouse.length < this.options.maxMouse) {
            this.telemetry.mouse.push({ x: x, y: y, t: this._now() });
        }
    };

    CaptchaClient.prototype._collectKey = function(e) {
        if (e && e === this._lastKeyEvent) return;
        this._lastKeyEvent = e || null;
        if (this.telemetry.keys.length < this.options.maxKeys) {
            this.telemetry.keys.push({ t: this._now() });
        }
    };

    CaptchaClient.prototype._now = function() {
        return (root.performance && performance.now) ? performance.now() : Date.now();
    };

    CaptchaClient.prototype._refreshStaleChallenge = function(element) {
        if (!this.token || !this.challengeExpiresAt) return;
        if (element && element.value) return;
        if (Date.now() < this.challengeExpiresAt - 120000) return;
        this.reset().catch(function() {});
    };

    CaptchaClient.prototype.attachInput = function(element) {
        var self = this;
        element.addEventListener('keydown', function(e) {
            self._collectKey(e);
        }, true);
        element.addEventListener('focus', function() {
            self._refreshStaleChallenge(element);
        }, true);
        return this;
    };

    CaptchaClient.prototype.start = function() {
        var self = this;
        this.active = true;
        this._resetTelemetry();
        this._emit('loading');

        return this._request('GET', '/api/captcha/challenge').then(function(data) {
            if (!data.success) {
                self.active = false;
                self._emit('error', { error: data.error });
                throw new Error(data.error);
            }

            self.token = data.token;
            self.signature = data.signature;
            self.image = data.image;
            self.imageType = data.image_type || 'image/png';
            self.expiresIn = data.expires_in;
            self.challengeExpiresAt = data.expires_in > 0 ? Date.now() + data.expires_in * 1000 : 0;
            self.shownAt = self._now();
            self.pow = {
                salt: data.pow ? data.pow.salt : null,
                difficulty: data.pow ? data.pow.difficulty : 0,
                solution: null,
                token: data.token
            };

            self._emit('challenge', {
                image: data.image,
                expiresIn: data.expires_in,
                token: data.token,
                powDifficulty: self.pow.difficulty
            });

            var challengeResult = {
                image: data.image,
                expiresIn: data.expires_in,
                token: data.token,
                powDifficulty: self.pow.difficulty
            };

            if (!self.pow.salt || !self.pow.difficulty || self.pow.difficulty < 1) {
                self.active = false;
                var powError = new Error('pow_required');
                powError.code = 'pow_required';
                self._emit('error', { error: 'pow_required' });
                throw powError;
            }

            self._emit('pow-start', { difficulty: self.pow.difficulty });

            self._powPromise = self._solvePow(self.pow.salt, self.pow.difficulty, self.token).then(function(nonce) {
                self.pow.solution = nonce;
                self._emit('pow-done', { nonce: nonce });
                return nonce;
            });

            return self._powPromise.then(function() {
                return challengeResult;
            });
        }, function(err) {
            self.active = false;
            self._emit('error', { error: 'network', detail: String(err) });
            throw err;
        });
    };

    CaptchaClient.prototype._cancelPow = function() {
        this._powPromise = null;
        if (this._powAbort) {
            var abort = this._powAbort;
            this._powAbort = null;
            abort();
        }
        if (this._powWorker) {
            try { this._powWorker.terminate(); } catch (e) {}
            this._powWorker = null;
        }
        if (this._powTimer) {
            clearTimeout(this._powTimer);
            this._powTimer = null;
        }
    };

    CaptchaClient.prototype._solvePow = function(salt, difficulty, token) {
        var self = this;

        this._cancelPow();

        if (!salt || !difficulty) {
            return Promise.resolve(null);
        }

        return new Promise(function(resolve, reject) {
            var settled = false;
            var cancelled = false;
            var jobSalt = salt;

            function isCancelled() {
                return cancelled || settled;
            }

            function done(nonce) {
                if (settled) return;
                settled = true;
                self._powAbort = null;
                resolve(nonce);
            }

            function fail(err) {
                if (settled) return;
                settled = true;
                self._powAbort = null;
                reject(err);
            }

            self._powAbort = function() {
                cancelled = true;
                fail(new Error('pow cancelled'));
            };

            function mineChunked() {
                var prefix = new Array(2 * Math.floor(difficulty / 8) + 1).join('0');
                var rem = difficulty % 8;
                var limit = rem > 0 ? Math.pow(2, 8 - rem) : 0;
                var nonce = 0;
                var deadline = Date.now() + self.options.powTimeout;

                function step() {
                    if (isCancelled() || self.pow.salt !== jobSalt) {
                        return;
                    }
                    if (Date.now() > deadline) {
                        fail(new Error('pow timeout'));
                        return;
                    }
                    var chunkEnd = Date.now() + 30;
                    while (Date.now() < chunkEnd) {
                        var h = sha256Hex(salt + nonce);
                        var ok = (h.substring(0, prefix.length) === prefix);
                        if (ok && rem > 0) {
                            ok = parseInt(h.substr(prefix.length, 2), 16) < limit;
                        }
                        if (ok) {
                            done(nonce);
                            return;
                        }
                        nonce++;
                    }
                    self._powTimer = setTimeout(step, 0);
                }
                step();
            }

            try {
                var blob = new Blob([WORKER_SRC], { type: 'application/javascript' });
                var worker = new Worker(URL.createObjectURL(blob));
                self._powWorker = worker;
                worker.onmessage = function(e) {
                    if (self._powWorker === worker) {
                        worker.terminate();
                        self._powWorker = null;
                    }
                    if (self.pow.salt !== jobSalt) return;
                    done(e.data.nonce);
                };
                worker.onerror = function() {
                    if (self._powWorker === worker) {
                        worker.terminate();
                        self._powWorker = null;
                    }
                    if (isCancelled()) return;
                    mineChunked();
                };
                worker.postMessage({ salt: salt, difficulty: difficulty });
            } catch (e) {
                mineChunked();
            }
        });
    };

    CaptchaClient.prototype._solvePowSync = function(salt, difficulty, deadline) {
        var prefix = new Array(2 * Math.floor(difficulty / 8) + 1).join('0');
        var rem = difficulty % 8;
        var limit = rem > 0 ? Math.pow(2, 8 - rem) : 0;
        var nonce = 0;
        var until = deadline || (Date.now() + this.options.powTimeout);

        while (Date.now() < until) {
            var h = sha256Hex(salt + nonce);
            var ok = (h.substring(0, prefix.length) === prefix);
            if (ok && rem > 0) {
                ok = parseInt(h.substr(prefix.length, 2), 16) < limit;
            }
            if (ok) return nonce;
            nonce++;
        }
        throw new Error('pow timeout');
    };

    CaptchaClient.prototype.render = function(container) {
        if (!this.image) {
            return false;
        }
        var img = document.createElement('img');
        img.src = this.image;
        img.alt = 'captcha';
        img.style.maxWidth = '100%';
        img.style.borderRadius = '4px';
        container.innerHTML = '';
        container.appendChild(img);
        this._emit('rendered', { container: container, image: img });
        return true;
    };

    CaptchaClient.PERMANENT_ERRORS = {
        'suspicious behavior': true,
        'invalid proof of work': true,
        'token not found': true,
        'token expired': true,
        'too many attempts': true,
        'invalid signature': true
    };

    CaptchaClient.prototype._verifyWithPow = function(answer) {
        var self = this;

        this.telemetry.meta.solve_time = this._now() - this.shownAt;

        if (typeof screen !== 'undefined') {
            this.telemetry.meta.screen = { w: screen.width, h: screen.height };
        }

        return this._request('POST', '/api/captcha/verify', {
            token: this.token,
            answer: answer,
            signature: this.signature,
            pow: this.pow.solution,
            events: {
                mouse: this.telemetry.mouse,
                keys: this.telemetry.keys,
                meta: this.telemetry.meta
            }
        }).then(function(data) {
            if (data.success) {
                self.active = false;
                var result = {
                    token: self.token,
                    accessSignature: data.access_signature,
                    score: data.score
                };
                self._emit('success', result);
                return result;
            }

            var permanent = CaptchaClient.PERMANENT_ERRORS[data.error] === true;
            self._emit('failure', {
                error: data.error,
                code: data.code,
                score: data.score,
                permanent: permanent
            });

            if (permanent) {
                self._cancelPow();
                self.token = null;
                self.signature = null;
                self.pow = { salt: null, difficulty: 0, solution: null, token: null };
            }

            var err = new Error(data.error);
            err.code = data.code || data.error;
            err.score = data.score;
            err.permanent = permanent;
            err.retryAfter = data.retry_after;
            throw err;
        }, function(err) {
            self._emit('error', { error: 'network', detail: String(err) });
            throw err;
        });
    };

    CaptchaClient.prototype.verify = function(answer) {
        var self = this;

        if (!this.token || !this.signature) {
            return Promise.reject(new Error('no active challenge'));
        }
        if (!answer) {
            return Promise.reject(new Error('empty answer'));
        }

        var ready = this.pow.solution !== null && this.pow.solution !== undefined && this.pow.token === this.token;
        if (ready) {
            return this._verifyWithPow(answer);
        }

        if (this._powPromise) {
            return this._powPromise.then(function() {
                var stillReady = self.pow.solution !== null && self.pow.solution !== undefined && self.pow.token === self.token;
                if (!stillReady) {
                    var powErr = new Error('pow_required');
                    powErr.code = 'pow_required';
                    powErr.permanent = false;
                    throw powErr;
                }
                return self._verifyWithPow(answer);
            });
        }

        var err = new Error('pow_required');
        err.code = 'pow_required';
        err.permanent = false;
        return Promise.reject(err);
    };

    CaptchaClient.prototype.reset = function() {
        this._cancelPow();
        this.token = null;
        this.signature = null;
        this.image = null;
        this.imageType = null;
        this.challengeExpiresAt = 0;
        this.pow = { salt: null, difficulty: 0, solution: null, token: null };
        this._resetTelemetry();
        return this.start();
    };

    CaptchaClient.prototype.destroy = function() {
        for (var i = 0; i < this._boundHandlers.length; i++) {
            var h = this._boundHandlers[i];
            h[1].removeEventListener(h[0], h[2]);
        }
        this._cancelPow();
        this._boundHandlers = [];
        this._listeners = {};
        this.active = false;
        this.token = null;
        this.signature = null;
        this.image = null;
        this.imageType = null;
        this.challengeExpiresAt = 0;
        this.pow = { salt: null, difficulty: 0, solution: null, token: null };
    };

    CaptchaClient.prototype._resetTelemetry = function() {
        this.telemetry.mouse = [];
        this.telemetry.keys = [];
        this.telemetry.meta = { solve_time: 0, screen: null };
        this._lastKeyEvent = null;
    };

    CaptchaClient.prototype._request = function(method, path, body) {
        var self = this;
        var url = this.options.apiBase + path;

        var opts = {
            method: method,
            headers: { 'Content-Type': 'application/json' }
        };

        if (body) {
            opts.body = JSON.stringify(body);
        }

        var timeoutId;
        var timeout = new Promise(function(_, reject) {
            timeoutId = setTimeout(function() {
                reject(new Error('timeout'));
            }, self.options.timeout);
        });

        var request = fetch(url, opts).then(function(response) {
            return response.text().then(function(text) {
                try {
                    return JSON.parse(text);
                } catch (e) {
                    var err = new Error('invalid response ' + response.status);
                    err.status = response.status;
                    throw err;
                }
            });
        });

        return Promise.race([request, timeout]).then(function(result) {
            clearTimeout(timeoutId);
            return result;
        }, function(err) {
            clearTimeout(timeoutId);
            throw err;
        });
    };

    CaptchaClient.version = '2.0.1';

    return CaptchaClient;
});
