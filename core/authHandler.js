var db = require('../models')
var bCrypt = require('bcrypt')
var md5 = require('md5')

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
	if (req.body.login) {
		const loginInput = req.body.login;
		const login = typeof loginInput === 'string' ? loginInput : '';
		db.User.find({
			where: {
				'login': login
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
		}).catch(function (err) {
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
		db.User.find({
			attributes: ['id', 'login'],
			where: {
				'login': req.query.login
			}
		}).then(user => {
			if (user) {
				if (req.query.token == md5(req.query.login)) {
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
	if (req.body.password && req.body.cpassword && req.body.login && req.body.token) {
		if (req.body.password == req.body.cpassword) {
			const loginInput = req.body.login;
			const login = typeof loginInput === 'string' ? loginInput : '';
			db.User.find({
				attributes: ['id', 'login', 'password'],
				where: {
					'login': login
				}
			}).then(user => {
				if (user) {
					if (req.body.token == md5(req.body.login)) {
						user.password = bCrypt.hashSync(req.body.password, bCrypt.genSaltSync(10), null)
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