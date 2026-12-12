var express = require('express')
var bodyParser = require('body-parser')
var passport = require('passport')
var session = require('express-session')
var ejs = require('ejs')
var morgan = require('morgan')
const fileUpload = require('express-fileupload');
var config = require('./config/server')

//Initialize Express
var app = express()
app.disable('x-powered-by')
require('./core/passport')(passport)
app.use(function(req, res, next) {
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  next()
})
app.use(function(req, res, next) {
  if(req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE'){
    var host = req.headers.host
    var origin = req.headers.origin
    var referer = req.headers.referer
    var allowed = false
    if(origin){
      allowed = (origin === 'http://' + host || origin === 'https://' + host)
    } else if(referer){
      allowed = (referer.indexOf('http://' + host + '/') === 0 || referer.indexOf('https://' + host + '/') === 0)
    }
    if(!allowed){
      return res.status(403).send('Invalid request origin')
    }
  }
  next()
})
app.use(express.static('public'))
app.set('view engine','ejs')
app.use(morgan('tiny'))
app.use(bodyParser.urlencoded({ extended: false }))
app.use(fileUpload());

// Enable for Reverse proxy support
// app.set('trust proxy', 1) 

// Intialize Session
app.use(session({
  secret: 'keyboard cat',
  resave: true,
  saveUninitialized: true,
  cookie: { secure: process.env.NODE_ENV === 'production', httpOnly: true }
}))

// Initialize Passport
app.use(passport.initialize())
app.use(passport.session())

// Initialize express-flash
app.use(require('express-flash')());

// Routing
app.use('/app',require('./routes/app')())
app.use('/',require('./routes/main')(passport))

// Start Server
app.listen(config.port, config.listen)