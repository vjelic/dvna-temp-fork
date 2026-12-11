var db = require('../models')
var bCrypt = require('bcrypt')
var crypto = require('crypto')
var resetTokens = {}
var TOKEN_TTL = 15 * 60 * 1000

function issueToken (userId) {
	resetTokens[userId] = {
		token: crypto.randomBytes(20).toString('hex'),
		expiresAt: Date.now() + TOKEN_TTL
	}
	return resetTokens[userId].token
}

function validateToken (userId, token) {
	var resetToken = resetTokens[userId]
	return !!(resetToken && typeof token === 'string' && resetToken.expiresAt > Date.now() && resetToken.token === token)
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
	if (typeof req.body.login === 'string') {
		db.User.find({
			where: {
				'login': req.body.login
			}
		}).then(user => {
			if (user) {
				issueToken(user.id)
				// Send reset link via email happens here
				req.flash('info', 'Check email for reset link')
				res.redirect('/login')
			} else {
				req.flash('danger', "Invalid login username")
				res.redirect('/forgotpw')
			}
		}).catch(err => {
			console.error(err)
			req.flash('danger', "An error occurred")
			res.redirect('/forgotpw')
		})
	} else {
		req.flash('danger', "Invalid login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPw = function (req, res) {
	if (req.query.login) {
		if (typeof req.query.login !== 'string') {
			req.flash('danger', "Invalid login username")
			return res.redirect('/forgotpw')
		}
		var login = String(req.query.login)
		db.User.find({
			attributes: ['id', 'login'],
			where: {
				'login': login
			}
		}).then(user => {
			if (user) {
				if (validateToken(user.id, req.query.token)) {
					res.render('resetpw', {
						login: login,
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
		}).catch(err => {
			console.error(err)
			req.flash('danger', "An error occurred")
			res.redirect('/forgotpw')
		})
	} else {
		req.flash('danger', "Non Existant login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPwSubmit = function (req, res) {
	if (req.body.password && req.body.cpassword && typeof req.body.login === 'string' && typeof req.body.token === 'string') {
		if (req.body.password == req.body.cpassword) {
			db.User.find({
				attributes: ['id', 'login'],
				where: {
					'login': req.body.login
				}
			}).then(user => {
				if (user) {
					if (validateToken(user.id, req.body.token)) {
						user.password = bCrypt.hashSync(req.body.password, bCrypt.genSaltSync(10), null)
						user.save().then(function () {
							delete resetTokens[user.id]
							req.flash('success', "Passowrd successfully reset")
							res.redirect('/login')
						}).catch(function (error) {
							console.error(error)
							req.flash('danger', "An error occurred")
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
			}).catch(err => {
				console.error(err)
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