var db = require('../models')
var bCrypt = require('bcrypt')
var crypto = require('crypto')

function verifyResetToken(user, submittedToken) {
	if (!user || typeof user.resetToken !== 'string' || !user.resetToken || !(user.resetTokenExpires > Date.now())) {
		return false
	}
	if (typeof submittedToken !== 'string') {
		return false
	}
	var expected = Buffer.from(user.resetToken, 'utf8')
	var provided = Buffer.from(submittedToken, 'utf8')
	return expected.length === provided.length && crypto.timingSafeEqual(expected, provided)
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
	if (typeof req.body.login !== 'string') {
		req.flash('danger', "Invalid login parameter")
		res.redirect('/forgotpw')
		return
	}
	if (req.body.login) {
		db.User.find({
			where: {
				'login': req.body.login
			}
		}).then(user => {
			if (user) {
				user.resetToken = crypto.randomBytes(20).toString('hex')
				user.resetTokenExpires = Date.now() + 3600000
				user.save().then(function () {
					// Send reset link via email happens here
					req.flash('info', 'Check email for reset link')
					res.redirect('/login')
				}).catch(function (err) {
					console.error(err)
					res.status(500).send('An error occurred')
				})
			} else {
				req.flash('danger', "Invalid login username")
				res.redirect('/forgotpw')
			}
		}).catch(function (err) {
			console.error(err)
			res.status(500).send('An error occurred')
		})
	} else {
		req.flash('danger', "Invalid login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPw = function (req, res) {
	if (typeof req.query.login !== 'string') {
		req.flash('danger', "Invalid login parameter")
		res.redirect('/forgotpw')
		return
	}
	if (req.query.login) {
		db.User.find({
			where: {
				'login': req.query.login
			}
		}).then(user => {
			if (user) {
				if (verifyResetToken(user, req.query.token)) {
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
		}).catch(function (err) {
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
	if (typeof req.body.login !== 'string' || typeof req.body.token !== 'string') {
		req.flash('danger', "Invalid request")
		res.redirect('/forgotpw')
		return
	}
	if (req.body.password && req.body.cpassword && req.body.login && req.body.token) {
		if (req.body.password == req.body.cpassword) {
			db.User.find({
				where: {
					'login': req.body.login
				}
			}).then(user => {
				if (user) {
					if (verifyResetToken(user, req.body.token)) {
						user.password = bCrypt.hashSync(req.body.password, bCrypt.genSaltSync(10), null)
						user.resetToken = null
						user.resetTokenExpires = null
						user.save().then(function () {
							req.flash('success', "Passowrd successfully reset")
							res.redirect('/login')
						}).catch(function (err) {
							console.error(err)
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
			}).catch(function (err) {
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