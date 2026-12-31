# Test the synchronization of archive files with their databases.
use lib "blib/lib";
use Carp qw(cluck);
use Majordomo;
use Mj::Log;
use Mj::Archive;

$SIG{__WARN__} = sub {cluck "--== $_[0]"};

print "1..16\n";

$| = 1;
$counter = 1;
$tmpdir = "/tmp/mjtest.$$";
$::LOCKDIR = $::TMPDIR = "$tmpdir/tmp";
$Majordomo::tmpdir = "$tmpdir/tmp";
$::log = new Mj::Log;

mkdir $tmpdir, 0700 or die;
mkdir "$tmpdir/tmp", 0700 or die;
mkdir "$tmpdir/.index", 0700 or die;
$file = "$tmpdir/bleeargh.200304";

$from = "From zork\@example.org  Fri Apr 11 12:00:00 2003\n";
@msgs = map { message($_) } (1..3);
$good = join '', map { $from . $_ } @msgs;

put($good);
($ok, $mess) = arc()->sync('200304', "$tmpdir/tmp", '');
ok($ok, "sync succeeds: $mess");
ok(get() eq $good, 'numbered messages are unaltered');

arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq $good, 'a second sync changes nothing');

# Remove the separators duplicated by earlier versions of sync.
put(join '', map { $from x 3 . $_ } @msgs);
arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq $good, 'duplicate separators are removed');

# The databases must match the repaired file.
for $i (1..3) {
  (undef, $out) = arc()->get_to_file("200304/$i", "$tmpdir/tmp/msg", undef, 1);
  open(MSG, "<$out") or die;
  $str = join '', <MSG>;
  close MSG;
  ok("$str\n" eq $msgs[$i - 1], "message $i is retrieved intact");
}

# A message without a number is given one, and only one separator.
($str = $msgs[0]) =~ s/^X-Archive-Number:.*\n//m;
put($from . $str);
arc()->sync('200304', "$tmpdir/tmp", '');
@tmp = get() =~ /^(From zork\@.*|X-Archive-Number: 200304\/\d+)$/mg;
ok(@tmp == 2, 'an unnumbered message has one separator and one number');

# Encoded and multipart messages must be copied, not encoded again.
$b64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJz\n" x 3;
@parts = (
  mime(1, "Content-Transfer-Encoding: base64\n", $b64),
  mime(2, "Content-Transfer-Encoding: quoted-printable\n",
       "caf=e9 =41=3D soft=\n break=20\n"),
  mime(3, "Content-Type: multipart/signed;\n\tboundary=\"BB\"\n",
       "Preamble\n--BB\nContent-type: text/plain;charset=utf-8\n" .
       "Content-Transfer-Encoding: quoted-printable\n\nA=3db=\nc\n" .
       "--BB\nContent-Transfer-Encoding: base64\n\n$b64\n--BB--\nEpilogue\n"),
  mime(4, "Content-Type: message/rfc822\n",
       "Subject: x\nContent-Transfer-Encoding: base64\n\n$b64"),
  mime(5, "Content-Type: multipart/mixed; boundary=\"BB\"\n",
       "--BB\nContent-Type: text/plain\n\nunterminated\n"),
);
$good = join '', map { $from . $_ } @parts;
put($good);
arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq $good, 'encoded messages are unaltered');
arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq $good, 'encoded messages are unaltered by a second sync');
$ok = 1;
for $i (1..5) {
  (undef, $out) = arc()->get_to_file("200304/$i", "$tmpdir/tmp/msg", undef, 1);
  open(MSG, "<$out") or die;
  $ok = 0 unless join('', <MSG>) . "\n" eq $parts[$i - 1];
  close MSG;
}
ok($ok, 'encoded messages are retrieved intact');

# Only the header is changed when a number is missing, wrong, or duplicated.
($str = $parts[0]) =~ s/^X-Archive-Number:.*\n//m;
put($from . $str);
arc()->sync('200304', "$tmpdir/tmp", '');
($tmp = get()) =~ s/^X-Archive-Number: 200304\/\d+\n//m;
ok($tmp eq $from . $str, 'only the number is added to an encoded message');

($str = $parts[0]) =~ s/^(X-Archive-Number:).*\n/$1\n 199901\/7\n/m;
put($from . $str);
arc()->sync('200304', "$tmpdir/tmp", '');
@tmp = get() =~ /^X-Archive-Number:(.*)$/mg;
ok(@tmp == 1 && $tmp[0] =~ /^ 200304\/\d+$/ && get() !~ /199901/,
   'a wrong number is replaced');

put($from . $parts[0] . $from . $parts[0]);
arc()->sync('200304', "$tmpdir/tmp", '');
@tmp = get() =~ /^X-Archive-Number: (.*)$/mg;
ok("@tmp" eq '200304/1 200304/2', 'a duplicate number is replaced');

# A final message without a trailing blank line is kept.
($str = $good) =~ s/\n\z//;
put($str);
arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq $good, 'the last message is kept without a trailing blank line');

# Earlier versions of sync also removed the blank line after an encoded
# message.
($str = join '', map { $from x 2 . $_ } @parts[0,1]) =~ s/\n\n$from/\n$from/;
put($str);
arc()->sync('200304', "$tmpdir/tmp", '');
ok(get() eq join('', map { $from . $_ } @parts[0,1]),
   'messages without a blank line between them are separated');

sub mime {
  my ($num, $head, $body) = @_;
  return "Received: from example.org by example.com; " .
         "11 Apr 2003 12:00:00 +0000\nFrom: zork\@example.org\n" .
         "Subject:   Message  $num\n${head}X-Archive-Number: 200304/$num\n" .
         "\n$body\n";
}

sub message {
  my $num = shift;
  return <<EOT;
Received: from example.org by example.com; 11 Apr 2003 12:00:00 +0000
From: zork\@example.org
Subject: Message $num
Message-Id: <$num\@example.org>
X-Archive-Number: 200304/$num

Body of message $num.
From here on, this line is not a separator.

From this one either.
>From quoted.

EOT
}

sub arc {
  return new Mj::Archive $tmpdir, 'bleeargh', 'monthly', 'unlimited', 'text';
}

sub put {
  open(ARC, ">$file") or die;
  print ARC @_;
  close ARC;
}

sub get {
  open(ARC, "<$file") or die;
  my $str = join '', <ARC>;
  close ARC;
  return $str;
}

sub ok {
  my ($result, $name) = @_;
  chomp $name;
  print $result ? '' : 'not ', "ok $counter - $name\n";
  $counter++;
}

END {
  system("/bin/rm -rf $tmpdir") if $tmpdir;
}

1;
#
### Local Variables: ***
### cperl-indent-level:2 ***
### End: ***
