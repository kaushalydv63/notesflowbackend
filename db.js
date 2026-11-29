const mysql = require("mysql2/promise");

const pool = mysql.createPool({

    host: "localhost",
    port: 3307,

    user: "root",
    password: "YourNewStrongPassword123!",

    database: "u205680228_cricket_score",

    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0

});


pool.getConnection()
.then(connection => {

    console.log("MySQL Database Connected Successfully!");

    connection.release();

})
.catch(error => {

    console.log("Database Connection Error:", error.message);

});


module.exports = pool;