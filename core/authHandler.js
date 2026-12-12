var db = require('../models')
var bCrypt = require('bcrypt')
var md5 = require('md5')
const Op = db.Sequelize.Op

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
		db.User.findOne({
			where: {
				'login': { [Op.eq]: req.body.login }
			}
		}).then(user => {
			if (user) {
				// Send reset link via email happens here
				req.flash('info', 'Check email for reset link')
				res.redirect('/login')
			} else {
				req.flash('info', 'Check email for reset link')
				res.redirect('/login')
			}
		}).catch(err => {
			console.error(err)
			res.status(500).send('An error occurred')
		})
	} else {
		req.flash('danger', "Invalid login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPw = function (req, res) {
	if (typeof req.query.login === 'string' && req.query.login) {
		db.User.findOne({
			attributes: ['id', 'login'],
			where: {
				'login': { [Op.eq]: req.query.login }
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
		}).catch(err => {
			console.error(err)
			res.status(500).send('An error occurred')
		})
	} else {
		req.flash('danger', "Non Existant login username")
		res.redirect('/forgotpw')
	}
}

module.exports.resetPwSubmit = function (req, res) {
	if (req.body.password && req.body.cpassword && typeof req.body.login === 'string' && req.body.login && req.body.token) {
		if (req.body.password == req.body.cpassword) {
			db.User.findOne({
				attributes: ['id', 'login', 'password'],
				where: {
					'login': { [Op.eq]: req.body.login }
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
							res.status(500).send('An error occurred while resetting the password')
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
				res.status(500).send('An error occurred')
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