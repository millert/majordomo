# Test the synchronization of archive files with their databases.
use lib "blib/lib";
use Carp qw(cluck);
use Majordomo;
use Mj::Log;
use Mj::Archive;

$SIG{__WARN__} = sub {cluck "--== $_[0]"};

print "1..8\n";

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
