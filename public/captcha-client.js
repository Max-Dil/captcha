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
        timeout: 15000
    };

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
        this.expiresIn = 0;
        this.shownAt = 0;
        this.active = false;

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
            self._collectKey();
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

    CaptchaClient.prototype._collectKey = function() {
        if (this.telemetry.keys.length < this.options.maxKeys) {
            this.telemetry.keys.push({ t: this._now() });
        }
    };

    CaptchaClient.prototype._now = function() {
        return (root.performance && performance.now) ? performance.now() : Date.now();
    };

    CaptchaClient.prototype.attachInput = function(element) {
        var self = this;
        element.addEventListener('keydown', function() {
            self._collectKey();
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
            self.expiresIn = data.expires_in;
            self.shownAt = self._now();

            self._emit('challenge', {
                image: data.image,
                expiresIn: data.expires_in,
                token: data.token
            });

            return {
                image: data.image,
                expiresIn: data.expires_in,
                token: data.token
            };
        }, function(err) {
            self.active = false;
            self._emit('error', { error: 'network', detail: String(err) });
            throw err;
        });
    };

    CaptchaClient.prototype.render = function(container) {
        if (!this.image) {
            return false;
        }
        container.innerHTML = this.image;
        this._emit('rendered', { container: container });
        return true;
    };

    CaptchaClient.prototype.verify = function(answer) {
        var self = this;

        if (!this.token || !this.signature) {
            return Promise.reject(new Error('no active challenge'));
        }
        if (!answer) {
            return Promise.reject(new Error('empty answer'));
        }

        this.telemetry.meta.solve_time = this._now() - this.shownAt;

        if (typeof screen !== 'undefined') {
            this.telemetry.meta.screen = { w: screen.width, h: screen.height };
        }

        return this._request('POST', '/api/captcha/verify', {
            token: this.token,
            answer: answer,
            signature: this.signature,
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

            var permanent = data.error !== 'incorrect answer';
            self._emit('failure', {
                error: data.error,
                score: data.score,
                permanent: permanent
            });

            if (permanent) {
                self.token = null;
                self.signature = null;
            }

            var err = new Error(data.error);
            err.score = data.score;
            err.permanent = permanent;
            throw err;
        }, function(err) {
            self._emit('error', { error: 'network', detail: String(err) });
            throw err;
        });
    };

    CaptchaClient.prototype.reset = function() {
        this.token = null;
        this.signature = null;
        this.image = null;
        this._resetTelemetry();
        return this.start();
    };

    CaptchaClient.prototype.destroy = function() {
        for (var i = 0; i < this._boundHandlers.length; i++) {
            var h = this._boundHandlers[i];
            h[1].removeEventListener(h[0], h[2]);
        }
        this._boundHandlers = [];
        this._listeners = {};
        this.active = false;
        this.token = null;
        this.signature = null;
    };

    CaptchaClient.prototype._resetTelemetry = function() {
        this.telemetry.mouse = [];
        this.telemetry.keys = [];
        this.telemetry.meta = { solve_time: 0, screen: null };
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
            return response.json();
        });

        return Promise.race([request, timeout]).then(function(result) {
            clearTimeout(timeoutId);
            return result;
        }, function(err) {
            clearTimeout(timeoutId);
            throw err;
        });
    };

    CaptchaClient.version = '2.0.0';

    return CaptchaClient;
});
