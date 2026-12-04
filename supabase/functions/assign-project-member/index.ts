import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

Deno.serve(async (request) => {
  if (request.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });

  try {
    const supabaseUrl = Deno.env.get('SUPABASE_URL');
    const anonKey = Deno.env.get('SUPABASE_ANON_KEY');
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');

    if (!supabaseUrl || !anonKey || !serviceRoleKey) {
      throw new Error('Supabase function environment is not configured.');
    }

    const authorization = request.headers.get('Authorization');
    if (!authorization) return json({ message: 'Sign in required.' }, 401);

    const callerClient = createClient(supabaseUrl, anonKey, {
      global: { headers: { Authorization: authorization } },
    });
    const { data: authData, error: authError } = await callerClient.auth.getUser();
    if (authError || !authData.user) return json({ message: 'Sign in required.' }, 401);

    const body = await request.json();
    const projectId = Number(body.projectId);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const role = String(body.role || '').trim();

    if (!Number.isSafeInteger(projectId) || projectId < 1 || !name || !email) {
      return json({ message: 'Project, name, and a valid email are required.' }, 400);
    }

    const { data: project, error: projectError } = await callerClient
      .from('projects')
      .select('project_id')
      .eq('project_id', projectId)
      .maybeSingle();

    if (projectError) throw projectError;
    if (!project) return json({ message: 'Project not found or access denied.' }, 404);

    const adminClient = createClient(supabaseUrl, serviceRoleKey);

    // Check if user is already in team_members for this project
    const { data: existingMember } = await adminClient
      .from('team_members')
      .select('team_member_id')
      .eq('project_id', projectId)
      .eq('email', email)
      .maybeSingle();

    if (existingMember) {
      return json({ message: `${email} is already a member of this project.` }, 400);
    }

    // Attempt to invite user
    let invitedUser: any = null;
    let inviteSent = false;

    const { data: inviteData, error: inviteError } =
      await adminClient.auth.admin.inviteUserByEmail(email, {
        data: { full_name: name },
      });

    if (!inviteError && inviteData?.user) {
      invitedUser = inviteData.user;
      inviteSent = true;
    } else {
      // If invite failed (e.g. user already registered or rate limited), look up existing user
      const { data: usersData } = await adminClient.auth.admin.listUsers();
      const existing = usersData?.users?.find(
        (u) => u.email?.toLowerCase() === email
      );

      if (existing) {
        invitedUser = existing;
      } else {
        // Return the actual invite error message (e.g., rate limit)
        throw new Error(inviteError?.message || 'Could not invite user by email.');
      }
    }

    if (!invitedUser?.id) {
      throw new Error('Unable to find or create user for this email.');
    }

    const { error: memberError } = await adminClient.from('team_members').insert({
      project_id: projectId,
      user_id: invitedUser.id,
      name,
      email,
      role: role || null,
    });

    if (memberError) throw memberError;

    return json({
      message: inviteSent
        ? `Invitation sent to ${email}.`
        : `Added ${name} to the project.`,
    });
  } catch (error) {
    console.error('assign-project-member error:', error);
    return json(
      { message: error instanceof Error ? error.message : 'Could not assign member.' },
      400
    );
  }
});
