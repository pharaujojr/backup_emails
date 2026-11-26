<?php

class admin_autologin extends rcube_plugin
{
    public $task = '.*';

    public function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
    }

    public function startup($args)
    {
        if (!empty($_GET['_autologin'])) {
            if (!empty($_SESSION['user_id'])) {
                rcmail::get_instance()->kill_session();
            }

            $args['task'] = 'login';
            $args['action'] = 'login';
        }

        return $args;
    }

    public function authenticate($args)
    {
        if (empty($_GET['_autologin'])) {
            return $args;
        }

        $token = (string) $_GET['_autologin'];
        $secret = (string) getenv('ROUNDCUBE_AUTOLOGIN_SECRET');
        $exchange_url = (string) getenv('ROUNDCUBE_AUTOLOGIN_EXCHANGE_URL');
        if ($token === '' || $secret === '' || $exchange_url === '') {
            return $args;
        }

        $signature = hash_hmac('sha256', $token, $secret);
        $payload = http_build_query(['token' => $token], '', '&');
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", [
                    'Content-Type: application/x-www-form-urlencoded',
                    'X-Autologin-Signature: ' . $signature,
                    'Content-Length: ' . strlen($payload),
                ]),
                'content' => $payload,
                'timeout' => 8,
                'ignore_errors' => true,
            ],
        ]);

        $response = @file_get_contents($exchange_url, false, $context);
        if ($response === false) {
            return $args;
        }

        $data = json_decode($response, true);
        if (empty($data['ok']) || empty($data['email']) || empty($data['password'])) {
            return $args;
        }

        $args['user'] = $data['email'];
        $args['pass'] = $data['password'];
        $args['cookiecheck'] = false;
        $args['valid'] = true;

        return $args;
    }
}
