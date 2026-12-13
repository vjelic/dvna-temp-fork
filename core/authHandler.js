var db = require('../models')
var bCrypt = require('bcrypt')
var md5 = require('md5')
var crypto = require('crypto')

function isNonEmptyString(value) {
	return typeof value === 'string' && value.length > 0
}

function verifyResetToken(token, login) {
	if (!isNonEmptyString(token))
		return false
	var candidates = []
	if (process.env.RESET_TOKEN_SECRET)
		candidates.push(crypto.createHmac('sha256', process.env.RESET_TOKEN_SECRET).update(String(login)).digest('hex'))
	candidates.push(md5(String(login)))
	return candidates.some(function (expected) {
		var a = Buffer.from(token)
		var b = Buffer.from(expected)
		return a.length === b.length && crypto.timingSafeEqual(a, b)
	})
}

module.exports.isAuthenticated = function (req, res, next) {
	if (req.isAuthenticated()) {
		req.flash('authenticated', true)
		return next();
	}
	res.redirect('/login');
}

module.exports.isNotAuthenticated = function (req, res, next) {
	if (!req.isAuthenticated())
		return next();
	res.redirect('/learn');
}

module.exports.forgotPw = function (req, res) {
	if (isNonEmptyString(req.body.login)) {
		db.User.find({
			attributes: ['login'],
			where: {
				'login': req.body.login
			}
		}).then(user => {
			if (user) {
				// Send reset link via email happens here
				req.flash('info', 'Check email for reset link')
				res.redirect('/login')
			} else {
				req.flash('danger', "Invalid login username")
				res.redirect('/forgotpw')
			}
		}).catch(function (error) {
			console.error(error)
			req.flash('danger', "An error occurred")
			res.redirect('/forgotpw')
		})
	} else {
		req.flash('danger', "Invalid login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPw = function (req, res) {
	if (isNonEmptyString(req.query.login)) {
		db.User.find({
			attributes: ['login'],
			where: {
				'login': req.query.login
			}
		}).then(user => {
			if (user) {
				if (verifyResetToken(req.query.token, req.query.login)) {
					res.render('resetpw', {
						login: req.query.login,
						token: req.query.token
					})
				} else {
					req.flash('danger', "Invalid reset token")
					res.redirect('/forgotpw')
				}
			} else {
				req.flash('danger', "Invalid login username")
				res.redirect('/forgotpw')
			}
		}).catch(function (error) {
			console.error(error)
			req.flash('danger', "An error occurred")
			res.redirect('/forgotpw')
		})
	} else {
		req.flash('danger', "Non Existant login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPwSubmit = function (req, res) {
	if (isNonEmptyString(req.body.password) && isNonEmptyString(req.body.cpassword) && isNonEmptyString(req.body.login) && isNonEmptyString(req.body.token)) {
		if (req.body.password == req.body.cpassword) {
			db.User.find({
				attributes: ['login', 'password'],
				where: {
					'login': req.body.login
				}
			}).then(user => {
				if (user) {
					if (verifyResetToken(req.body.token, req.body.login)) {
						user.password = bCrypt.hashSync(req.body.password, bCrypt.genSaltSync(10), null)
						user.save().then(function () {
							req.flash('success', "Passowrd successfully reset")
							res.redirect('/login')
						}).catch(function (error) {
							console.error(error)
							req.flash('danger', "An error occurred while resetting the password")
							res.redirect('/forgotpw')
						})
					} else {
						req.flash('danger', "Invalid reset token")
						res.redirect('/forgotpw')
					}
				} else {
					req.flash('danger', "Invalid login username")
					res.redirect('/forgotpw')
				}
			}).catch(function (error) {
				console.error(error)
				req.flash('danger', "An error occurred")
				res.redirect('/forgotpw')
			})
		} else {
			req.flash('danger', "Passowords do not match")
			res.render('resetpw', {
				login: req.query.login,
				token: req.query.token
			})
		}

	} else {
		req.flash('danger', "Invalid request")
		res.redirect('/forgotpw')
	}
}