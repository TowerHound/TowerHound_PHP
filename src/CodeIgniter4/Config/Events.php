<?php

// Found by CodeIgniter, which looks for this file in every package (Config\Modules).

use CodeIgniter\Events\Events;
use TowerHound\CodeIgniter4\Guard;

Events::on('pre_system', [Guard::class, 'protect'], 1);

// CodeIgniter Shield.
Events::on('failedLogin', [Guard::class, 'loginFailed']);
