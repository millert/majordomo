# Test the archive-get-immediate-raw command, which downloads messages in
# mbox format, by running the web interfaces and mj_shell.
use File::Copy 'copy';
use File::Path 'mkpath';
use Cwd;

# The prototype keeps a failed match from yielding an empty list.
sub ok ($$;$);

print "1..28\n";

$| = 1;
$counter = 1;

eval('$config = require "./.mj_config"');
ok(!$@, 'load the configuration');

$tmpdir = cwd . "/tmp.$$";
for (qw(bin locks SITE tmp test/GLOBAL/files test/GLOBAL/sessions
        test/GLOBAL/spool test/DEFAULT)) {
  mkpath("$tmpdir/$_", 0, 0700);
}
symlink "../../files", "$tmpdir/SITE/files" or die;
copy("t/global_config", "$tmpdir/test/GLOBAL/C_install") or die;
copy("t/default_config", "$tmpdir/test/DEFAULT/C_install") or die;

for (qw(mj_shell mj_wwwusr mj_wwwadm)) {
  fixup_script($_);
}

open(SITE, ">$tmpdir/SITE/config.pl") or die;
print SITE qq!
\$VAR1 = {
          'mta'           => '$config->{mta}',
          'mta_separator' => '$config->{mta_separator}',
          'mta_options'   => {
                              'maintain_config' => 0,
                              'maintain_vut' => 0,
                             },
          'cgi_bin'       => '$config->{cgi_bin}',
          'install_dir'   => '$config->{install_dir}',
          'site_password' => 'hurl',
          'database_backend' => '$config->{database_backend}',
        };
!;
close SITE;

# Create a list with an open archive.
shell('-u nobody@anonymous -p hurl configset GLOBAL addr_require_fqdn = 0');
shell('-u nobody@anonymous -p hurl configset GLOBAL addr_strict_domain_check = 0');
shell('-p hurl configset GLOBAL master_password = gonzo');
shell('-p gonzo configset GLOBAL whereami = example.com');
shell("-p gonzo configset GLOBAL tmpdir = $tmpdir/tmp");
# Force the messages to be retrieved in more than one group.
shell('-p gonzo configset GLOBAL chunksize = 10');
shell('-p gonzo createlist-nowelcome bleeargh nobody@example.com');
shell('-p gonzo configset bleeargh archive_access = open');

@msgs = (
  message(1, 'Ordinary', '', "Hello.\n"),
  message(2, 'Special', '',
          "<script>alert(\"x\")</script> & caf\xe9 \$LIST\n"),
  message(3, 'Hidden', "X-no-archive: yes\n", "Secret.\n"),
  message(4, 'Last', '', "Goodbye.\n"),
);

$dir = "$tmpdir/test/bleeargh/files/public/archive";
mkpath($dir, 0, 0700);
open(ARC, ">$dir/bleeargh.200304") or die;
print ARC join('', @msgs);
close ARC;
shell('-p gonzo archive-sync bleeargh 200304');

# Synchronizing can alter the messages, so read the results.
open(ARC, "<$dir/bleeargh.200304") or die;
$all = tidy(join('', <ARC>));
close ARC;
@msgs = split /(?<=\n\n)(?=From )/, $all;
$public = join('', @msgs[0,1,3]);
ok(@msgs == 4, 'the archive has four messages', $all);
$r = shell('-p gonzo archive-index bleeargh 200304');
ok($r =~ /Ordinary/ && $r =~ /Last/, 'the archive was synchronized', $r);
$r = cgi('mj_wwwusr', args('archive-get-immediate'));
ok($r =~ /&lt;script&gt;/, 'immediate mode alone is still escaped', $r);

# User interface
$r = cgi('mj_wwwusr', args('archive-get-immediate-raw'));
($h, $b) = split_headers($r);
ok($h =~ m!^Content-Type: application/mbox\s*$!mi, 'wwwusr content type', $h);
ok($h =~ m!^Content-Disposition: attachment; filename="bleeargh\.200304\.mbox"\s*$!mi,
   'wwwusr file name', $h);
ok(tidy($b) eq $public, 'wwwusr returns the unaltered public messages', $b);
ok($b !~ /Secret/, 'wwwusr omits hidden messages', $b);
$r = cgi('mj_wwwusr', args('archive-get-immediate-raw', extra => '200304/2'));
($h, $b) = split_headers($r);
ok(tidy($b) eq $msgs[1], 'wwwusr returns a single message', $b);

# Administrative interface
$r = cgi('mj_wwwadm', args('archive-get-immediate-raw', passw => 'gonzo'));
($h, $b) = split_headers($r);
ok($h =~ m!^Content-Type: application/mbox\s*$!mi, 'wwwadm content type', $h);
ok($h =~ m!^Content-Disposition: attachment; filename="bleeargh\.200304\.mbox"\s*$!mi,
   'wwwadm file name', $h);
ok(tidy($b) eq $all, 'wwwadm returns all messages', $b);

# No messages:  an ordinary page is shown.
for $i (['mj_wwwusr', ''], ['mj_wwwadm', 'gonzo']) {
  $r = cgi($i->[0], args('archive-get-immediate-raw', extra => '199901',
                         passw => $i->[1]));
  is_page($r, "$i->[0] with no matching messages");
}

# The file name cannot be used to inject headers.
$r = cgi('mj_wwwusr', args('archive-get-immediate-raw',
                           extra => "200304\r\nX-Evil: \"1\""));
($h, $b) = split_headers($r);
ok($h !~ /^X-Evil/mi, 'no header injection', $h);
ok($h =~ /filename="[\w.-]+"/, 'file name is sanitized', $h);
ok($b =~ /Goodbye/, 'messages are still returned', $b);

# An invalid password results in a login page with proper headers.
is_page(cgi('mj_wwwadm', args('archive-get-immediate-raw', passw => 'wrong')),
        'wwwadm with a bad password');

# The archive search form never displays unescaped messages.
$r = cgi('mj_wwwadm', args('archive-get-immediate-raw', passw => 'gonzo',
                           extra => undef, start_year => '2003',
                           victims => 'zork@example.org'));
ok($r =~ /^Content-Type: text\/html/mi && $r !~ /<script>alert/,
   'no unescaped messages in a page', $r);

# Access is still restricted.
shell('-p gonzo configset bleeargh archive_access = closed');
$r = cgi('mj_wwwusr', args('archive-get-immediate-raw'));
ok($r =~ /^Content-Type: text\/html/mi && $r !~ /Goodbye/,
   'archive_access is honored', $r);

# The summary includes download links.
shell('-p gonzo configset bleeargh archive_access = open');
for $i (['mj_wwwusr', ''], ['mj_wwwadm', 'gonzo']) {
  $r = cgi($i->[0], args('archive-summary', extra => undef,
                         passw => $i->[1]));
  ok($r =~ /func=archive-get-immediate-raw&amp;list=bleeargh&amp;extra=200304"/,
     "$i->[0] summary has a download link", $r);
}

sub ok ($$;$) {
  my ($result, $name, $got) = @_;
  print $result ? '' : 'not ', "ok $counter - $name\n";
  if (!$result and defined $got) {
    $got = substr($got, 0, 1500);
    $got =~ s/^/# /mg;
    print "$got\n";
  }
  $counter++;
}

# Three tests:  HTML content type, one set of headers, no attachment.
sub is_page {
  my ($r, $name) = @_;
  my ($h) = split_headers($r);
  ok($h =~ m!^Content-Type: text/html!mi, "$name: HTML", $r);
  ok($r =~ m!<html!i, "$name: page header", $r);
  ok($r !~ m!^Content-Disposition!mi, "$name: not a download", $r);
}

sub message {
  my ($num, $subject, $extra, $body) = @_;
  my $day = 10 + $num;
  return <<EOT;
From zork\@example.org  Fri Apr $day 12:00:00 2003
Received: from example.org by example.com; $day Apr 2003 12:00:00 +0000
From: zork\@example.org
Date: $day Apr 2003 12:00:00 +0000
Subject: $subject
Message-Id: <$num\@example.org>
${extra}X-Archive-Number: 200304/$num

$body
EOT
}

# Any number of blank lines may separate messages.
sub tidy {
  my $str = shift;
  $str =~ s/\n\n+(?=From |\z)/\n\n/g;
  $str;
}

sub split_headers {
  my ($h, $b) = split /\r?\n\r?\n/, $_[0], 2;
  return ($h, defined $b ? $b : '');
}

sub args {
  my $func = shift;
  my %args = (func => $func, list => 'bleeargh', extra => '200304',
              user => 'zork@example.org', @_);
  return map { defined $args{$_} ? "$_=" . uri($args{$_}) : () }
           sort keys %args;
}

sub uri {
  my $str = shift;
  $str =~ s/([^\w.-])/sprintf "%%%02X", ord $1/eg;
  $str;
}

sub shell {
  my $cmd = "$^X -T -I. -Iblib/lib $tmpdir/bin/mj_shell -Z --lockdir $tmpdir/locks -t $tmpdir -d test " . shift;
  return `$cmd 2>&1`;
}

sub cgi {
  my $script = shift;
  local $ENV{'GATEWAY_INTERFACE'} = 'CGI/1.1';
  local $ENV{'REQUEST_METHOD'}    = 'GET';
  local $ENV{'SCRIPT_NAME'}       = "/$script";
  local $ENV{'REMOTE_ADDR'}       = '127.0.0.1';
  local $ENV{'HTTP_HOST'}         = 'test';
  local $ENV{'QUERY_STRING'}      = join '&', @_, 'domain=test';
  my $out = `$^X -T -I. -Iblib/lib $tmpdir/bin/$script 2>>$tmpdir/errors`;
  return $out;
}

# Copy a script, replacing the installation directories.  The web interfaces
# refuse to run except as the configured user and group, so replace those
# with the user and group running the tests.
sub fixup_script {
  my $script = shift;
  my $dot = $config->{'wrappers'} ? '.' : '';
  my $gid = $) + 0;
  my $line;

  open(OSCRIPT, "<blib/script/$dot$script") or die;
  open(NSCRIPT, ">$tmpdir/bin/$script") or die;
  while (defined($line = <OSCRIPT>)) {
    if ($line =~ /^use lib .*;$/) {
      $line = "\$::LIBDIR = \$::LIBDIR;\n";
    }
    $line =~ s!^(\s+\$::TMPDIR\s*=).*!$1 "$tmpdir/tmp";!;
    $line =~ s!^(\s+\$::LISTDIR\s*=).*!$1 "$tmpdir";!;
    $line =~ s!^(\s+\$::LOCKDIR\s*=).*!$1 "$tmpdir/locks";!;
    $line =~ s!^(\s+\$::UID\s*=).*!$1 "$>";!;
    $line =~ s!^(\s+\$::GID\s*=).*!$1 "$gid";!;
    print NSCRIPT $line;
  }
  close NSCRIPT;
  close OSCRIPT;
}

END {
  system("/bin/rm -rf $tmpdir") if $tmpdir and !$ENV{'MJ_KEEP'};
}

1;
#
### Local Variables: ***
### cperl-indent-level:2 ***
### End: ***
