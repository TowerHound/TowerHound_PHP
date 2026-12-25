<?php

$routes = \Config\Services::routes();
$routes->get('/', '\App\Controllers\Test::index');
$routes->get('broken', '\App\Controllers\Test::broken');
$routes->post('echo', '\App\Controllers\Test::show');
$routes->post('login', '\App\Controllers\Test::login');
