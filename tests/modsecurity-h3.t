#!/usr/bin/perl

# Tests for ModSecurity module (HTTP/3).
# The Host header seen by ModSecurity comes from the :authority pseudo-header:
# present, with the raw value, and only once when the client also sends Host.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl');

# no "return" in the locations: it ends the request in the rewrite phase,
# before the ModSecurity access handler runs; static files are served instead

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS "@streq whee" "id:10,phase:2,deny,status:403"
            ';
        }

        # exactly one Host header, whatever the client sent
        location /count {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &REQUEST_HEADERS:Host "@eq 0" "id:20,phase:1,deny,status:403"
                SecRule &REQUEST_HEADERS:Host "@gt 1" "id:21,phase:1,deny,status:409"
            ';
        }

        # the raw :authority (case, trailing dot), not headers_in.server
        location /value {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &REQUEST_HEADERS:Host "!@eq 1" "id:30,phase:1,deny,status:403"
                SecRule REQUEST_HEADERS:Host "!@streq LocalHost." "id:31,phase:1,deny,status:412"
            ';
        }
    }
}
EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('index.html', 'SEE-THIS');
$t->write_file('count', 'SEE-THIS');
$t->write_file('value', 'SEE-THIS');

$t->run();
$t->plan(6);

###############################################################################

is(get('/', 'localhost'), 200, 'request');
is(get('/?what=whee', 'localhost'), 403, 'rules apply');
is(get('/count', 'localhost'), 200, 'Host from :authority');
is(get('/count', 'localhost', 'localhost'), 200, ':authority and Host: one Host');
is(get('/value', 'LocalHost.'), 200, 'Host value is the raw :authority');
is(get('/value', 'localhost'), 412, 'Host value checked');

###############################################################################

sub get {
	my ($path, $authority, $host) = @_;

	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({
		headers => [
			{ name => ':method', value => 'GET', mode => 0 },
			{ name => ':scheme', value => 'http', mode => 0 },
			{ name => ':path', value => $path, mode => 4 },
			{ name => ':authority', value => $authority, mode => 4 },
			$host ? { name => 'host', value => $host, mode => 4 } : (),
		]
	});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	return $frame->{headers}->{':status'};
}

###############################################################################
